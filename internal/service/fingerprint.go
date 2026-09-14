package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/system"
)

const (
	telemetryLimit   = 5000
	userAgentMaxSize = 512
)

type TrafficFingerprint struct {
	SrcIP  string
	Source string
	Value  string
}

type eveTelemetry struct {
	SrcIP string `json:"src_ip"`
	TLS   *struct {
		JA3 *struct {
			Hash string `json:"hash"`
		} `json:"ja3"`
		JA4 string `json:"ja4"`
	} `json:"tls"`
	HTTP *struct {
		UserAgent string `json:"http_user_agent"`
	} `json:"http"`
}

func ParseTrafficFingerprints(event system.RawEvent) []TrafficFingerprint {
	var rec eveTelemetry
	if err := json.Unmarshal([]byte(event.Payload), &rec); err != nil || rec.SrcIP == "" {
		return nil
	}

	var out []TrafficFingerprint
	add := func(source, value string) {
		if value = strings.TrimSpace(value); value != "" {
			out = append(out, TrafficFingerprint{SrcIP: rec.SrcIP, Source: source, Value: value})
		}
	}
	if rec.TLS != nil {
		if rec.TLS.JA3 != nil {
			add(models.FingerprintTLSJA3, rec.TLS.JA3.Hash)
		}
		add(models.FingerprintTLSJA4, rec.TLS.JA4)
	}
	if rec.HTTP != nil {
		ua := rec.HTTP.UserAgent
		if len(ua) > userAgentMaxSize {
			ua = ua[:userAgentMaxSize]
		}
		add(models.FingerprintHTTPUA, ua)
	}
	return out
}

type FingerprintScore struct {
	Signature  string
	Confidence float64
}

var (
	androidVersion = regexp.MustCompile(`Android (\d+(?:\.\d+)*)`)
	windowsVersion = regexp.MustCompile(`Windows NT (\d+\.\d+)`)
)

func ScoreFingerprint(source, value string) FingerprintScore {
	switch source {
	case models.FingerprintDHCPOpt60:
		return scoreVendorClass(value)
	case models.FingerprintHTTPUA:
		return scoreUserAgent(value)
	case models.FingerprintDHCPOpt55:
		return FingerprintScore{Confidence: 0.3}
	case models.FingerprintTLSJA3, models.FingerprintTLSJA4:
		return FingerprintScore{Confidence: 0.3}
	case models.FingerprintMDNS:
		return scoreMDNS(value)
	case models.FingerprintSSDP:
		return scoreSSDP(value)
	}
	return FingerprintScore{Confidence: 0.2}
}

func scoreVendorClass(value string) FingerprintScore {
	switch {
	case strings.HasPrefix(value, "android-dhcp-"):
		return FingerprintScore{"Android " + strings.TrimPrefix(value, "android-dhcp-"), 0.9}
	case strings.HasPrefix(value, "MSFT "):
		return FingerprintScore{"Windows", 0.9}
	case strings.HasPrefix(value, "dhcpcd-"):
		return FingerprintScore{"Linux (dhcpcd)", 0.7}
	case strings.HasPrefix(value, "udhcp"):
		return FingerprintScore{"Embedded Linux (BusyBox udhcpc)", 0.7}
	}
	return FingerprintScore{Confidence: 0.4}
}

func scoreUserAgent(ua string) FingerprintScore {
	switch {
	case strings.Contains(ua, "Tizen"):
		return FingerprintScore{"Tizen (Samsung)", 0.7}
	case strings.Contains(ua, "Web0S"), strings.Contains(ua, "webOS"):
		return FingerprintScore{"webOS (LG)", 0.7}
	case strings.Contains(ua, "Roku"):
		return FingerprintScore{"Roku", 0.7}
	case strings.Contains(ua, "PlayStation"):
		return FingerprintScore{"PlayStation", 0.7}
	case strings.Contains(ua, "Xbox"):
		return FingerprintScore{"Xbox", 0.7}
	case strings.Contains(ua, "iPhone"):
		return FingerprintScore{"iOS", 0.6}
	case strings.Contains(ua, "iPad"):
		return FingerprintScore{"iPadOS", 0.6}
	case strings.Contains(ua, "CrOS"):
		return FingerprintScore{"ChromeOS", 0.6}
	}
	if m := androidVersion.FindStringSubmatch(ua); m != nil {
		return FingerprintScore{"Android " + m[1], 0.6}
	}
	if m := windowsVersion.FindStringSubmatch(ua); m != nil {
		return FingerprintScore{"Windows NT " + m[1], 0.6}
	}
	switch {
	case strings.Contains(ua, "Macintosh"):
		return FingerprintScore{"macOS", 0.5}
	case strings.Contains(ua, "Linux"):
		return FingerprintScore{"Linux", 0.4}
	}
	return FingerprintScore{Confidence: 0.2}
}

func (o *DeviceObserver) recordTrafficFingerprints(ctx context.Context, obs *Observation) error {
	if o.deps.Suricata == nil {
		return nil
	}
	events, err := o.deps.Suricata.RecentTelemetry(ctx, nowUTC().Add(-resolverLookback), telemetryLimit)
	if err != nil {
		return fmt.Errorf("read traffic telemetry: %w", err)
	}

	var found []TrafficFingerprint
	for _, event := range events {
		found = append(found, ParseTrafficFingerprints(event)...)
	}
	return o.recordAttributedFingerprints(ctx, found, obs)
}

func (o *DeviceObserver) recordAttributedFingerprints(ctx context.Context, all []TrafficFingerprint, obs *Observation) error {
	seen := make(map[TrafficFingerprint]bool)
	var found []TrafficFingerprint
	var ips []string
	for _, fp := range all {
		if !seen[fp] {
			seen[fp] = true
			found = append(found, fp)
			ips = append(ips, fp.SrcIP)
		}
	}
	if len(found) == 0 {
		return nil
	}
	at := nowUTC()

	return database.Tx(ctx, o.deps.DB, func(_ context.Context, tx *gorm.DB) error {
		byIP, err := repository.DevicesByCurrentLeaseIP(tx, ips)
		if err != nil {
			return fmt.Errorf("attribute traffic fingerprints: %w", err)
		}
		for _, fp := range found {
			deviceID, ok := byIP[fp.SrcIP]
			if !ok {
				obs.UnattributedFingerprints++
				continue
			}
			score := ScoreFingerprint(fp.Source, fp.Value)
			added, err := repository.RecordFingerprint(tx, deviceID, fp.Source, fp.Value, score.Confidence, at)
			if err != nil {
				return fmt.Errorf("record fingerprint %s: %w", fp.Source, err)
			}
			if added {
				obs.FingerprintsRecorded++
			}
		}
		return nil
	})
}

func (o *DeviceObserver) logTelemetryProblem(ctx context.Context, err error) {
	slog.WarnContext(ctx, "observer: could not read traffic fingerprints; device state is unaffected", "error", err)
}

func RescoreLegacyFingerprints(ctx context.Context, db *gorm.DB) error {
	var rows []models.DeviceFingerprint
	if err := db.WithContext(ctx).Where("confidence >= 1").Find(&rows).Error; err != nil {
		return fmt.Errorf("load unscored fingerprints: %w", err)
	}
	for _, row := range rows {
		score := ScoreFingerprint(row.Source, row.Value)
		if err := db.WithContext(ctx).Model(&models.DeviceFingerprint{}).
			Where("id = ?", row.ID).Update("confidence", score.Confidence).Error; err != nil {
			return fmt.Errorf("rescore fingerprint %d: %w", row.ID, err)
		}
	}
	if len(rows) > 0 {
		slog.InfoContext(ctx, "rescored fingerprints recorded with a placeholder confidence", "count", len(rows))
	}
	return nil
}
