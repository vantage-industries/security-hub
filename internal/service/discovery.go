package service

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/textproto"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"security-hub/internal/models"
	"security-hub/internal/system"
)

const (
	discoveryLimit    = 5000
	discoveryValueMax = 256
)

var mdnsModelKeys = []string{"model", "md", "am", "mdl"}

func ParseDiscoveryFingerprints(p system.DiscoveryPacket) []TrafficFingerprint {
	var values []string
	var source string
	switch p.Protocol {
	case "mdns":
		source, values = models.FingerprintMDNS, parseMDNS(p.Payload)
	case "ssdp":
		source, values = models.FingerprintSSDP, parseSSDP(p.Payload)
	default:
		return nil
	}

	out := make([]TrafficFingerprint, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if len(v) > discoveryValueMax {
			v = v[:discoveryValueMax]
		}
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, TrafficFingerprint{SrcIP: p.SrcIP, Source: source, Value: v})
	}
	return out
}

func parseMDNS(payload []byte) []string {
	var msg dnsmessage.Message
	if err := msg.Unpack(payload); err != nil || !msg.Header.Response {
		return nil
	}

	var values []string
	records := append(append(msg.Answers, msg.Authorities...), msg.Additionals...)
	for _, rr := range records {
		switch body := rr.Body.(type) {
		case *dnsmessage.PTRResource:
			if service := mdnsServiceType(rr.Header.Name.String()); service != "" {
				values = append(values, service)
			}
		case *dnsmessage.SRVResource:
			if service := mdnsServiceType(rr.Header.Name.String()); service != "" {
				values = append(values, service)
			}
		case *dnsmessage.TXTResource:
			for _, entry := range body.TXT {
				key, value, ok := strings.Cut(entry, "=")
				if !ok || value == "" {
					continue
				}
				for _, k := range mdnsModelKeys {
					if strings.EqualFold(key, k) {
						values = append(values, "model="+value)
						break
					}
				}
			}
		}
	}
	return values
}

func mdnsServiceType(name string) string {
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(name), "."), ".")
	for i := len(labels) - 1; i > 0; i-- {
		if labels[i] != "_tcp" && labels[i] != "_udp" {
			continue
		}
		service := labels[i-1]
		if !strings.HasPrefix(service, "_") || service == "_dns-sd" || service == "_sub" {
			return ""
		}
		return service + "." + labels[i]
	}
	return ""
}

func parseSSDP(payload []byte) []string {
	r := textproto.NewReader(bufio.NewReader(bytes.NewReader(payload)))
	start, err := r.ReadLine()
	if err != nil {
		return nil
	}
	headers, err := r.ReadMIMEHeader()
	if err != nil && len(headers) == 0 {
		return nil
	}

	var values []string
	switch {
	case strings.HasPrefix(start, "NOTIFY "):
		if !strings.EqualFold(headers.Get("NTS"), "ssdp:alive") {
			return nil
		}
		if server := headers.Get("SERVER"); server != "" {
			values = append(values, "server="+server)
		}
		if nt := headers.Get("NT"); strings.HasPrefix(nt, "urn:") {
			values = append(values, "nt="+nt)
		}
	case strings.HasPrefix(start, "M-SEARCH "):
		if ua := headers.Get("USER-AGENT"); ua != "" {
			values = append(values, "user-agent="+ua)
		}
	}
	return values
}

func (o *DeviceObserver) recordDiscoveryFingerprints(ctx context.Context, obs *Observation) error {
	if o.deps.Discovery == nil {
		return nil
	}
	packets, err := o.deps.Discovery.RecentAnnouncements(ctx, nowUTC().Add(-resolverLookback), discoveryLimit)

	var found []TrafficFingerprint
	for _, p := range packets {
		found = append(found, ParseDiscoveryFingerprints(p)...)
	}
	if recordErr := o.recordAttributedFingerprints(ctx, found, obs); recordErr != nil {
		return recordErr
	}
	if err != nil {
		return fmt.Errorf("start discovery listeners: %w", err)
	}
	return nil
}

var mdnsServiceSignatures = map[string]FingerprintScore{
	"_googlecast._tcp":      {"Google Cast device", 0.7},
	"_airplay._tcp":         {"AirPlay receiver", 0.6},
	"_raop._tcp":            {"AirPlay audio receiver", 0.6},
	"_hap._tcp":             {"HomeKit accessory", 0.7},
	"_hap._udp":             {"HomeKit accessory (Thread)", 0.7},
	"_companion-link._tcp":  {"Apple device", 0.6},
	"_ipp._tcp":             {"Printer", 0.8},
	"_ipps._tcp":            {"Printer", 0.8},
	"_printer._tcp":         {"Printer", 0.8},
	"_pdl-datastream._tcp":  {"Printer", 0.8},
	"_scanner._tcp":         {"Scanner", 0.8},
	"_uscan._tcp":           {"Scanner", 0.8},
	"_spotify-connect._tcp": {"Spotify Connect device", 0.5},
	"_amzn-wplay._tcp":      {"Amazon Fire TV", 0.7},
	"_sonos._tcp":           {"Sonos speaker", 0.8},
	"_matter._tcp":          {"Matter device", 0.6},
	"_matterc._udp":         {"Matter device (commissioning)", 0.6},
	"_hue._tcp":             {"Philips Hue bridge", 0.8},
	"_esphomelib._tcp":      {"ESPHome device", 0.8},
	"_home-assistant._tcp":  {"Home Assistant", 0.9},
}

var appleModelPrefixes = []struct{ prefix, label string }{
	{"MacBook", "Mac (MacBook)"},
	{"iMac", "Mac (iMac)"},
	{"Macmini", "Mac (Mac mini)"},
	{"Mac", "Mac"},
	{"AppleTV", "Apple TV"},
	{"AudioAccessory", "HomePod"},
	{"iPhone", "iPhone"},
	{"iPad", "iPad"},
}

func scoreMDNS(value string) FingerprintScore {
	if model, ok := strings.CutPrefix(value, "model="); ok {
		for _, apple := range appleModelPrefixes {
			if strings.HasPrefix(model, apple.prefix) {
				return FingerprintScore{apple.label, 0.8}
			}
		}
		return FingerprintScore{model, 0.8}
	}
	if score, ok := mdnsServiceSignatures[value]; ok {
		return score
	}
	return FingerprintScore{Confidence: 0.3}
}

func scoreSSDP(value string) FingerprintScore {
	switch {
	case strings.HasPrefix(value, "user-agent="):
		return scoreUserAgent(strings.TrimPrefix(value, "user-agent="))
	case strings.HasPrefix(value, "server="):
		server := strings.ToLower(value)
		switch {
		case strings.Contains(server, "tizen"), strings.Contains(server, "samsung"):
			return FingerprintScore{"Samsung device", 0.6}
		case strings.Contains(server, "webos"):
			return FingerprintScore{"LG webOS TV", 0.6}
		case strings.Contains(server, "roku"):
			return FingerprintScore{"Roku", 0.7}
		case strings.Contains(server, "sonos"):
			return FingerprintScore{"Sonos speaker", 0.7}
		case strings.Contains(server, "synology"):
			return FingerprintScore{"Synology NAS", 0.7}
		}
		return FingerprintScore{Confidence: 0.3}
	case strings.HasPrefix(value, "nt=urn:dial-multiscreen-org:"):
		return FingerprintScore{"Casting target (DIAL)", 0.5}
	case strings.HasPrefix(value, "nt=urn:schemas-upnp-org:device:MediaRenderer:"):
		return FingerprintScore{"Media renderer", 0.5}
	case strings.HasPrefix(value, "nt=urn:schemas-upnp-org:device:InternetGatewayDevice:"):
		return FingerprintScore{"Router", 0.6}
	}
	return FingerprintScore{Confidence: 0.2}
}
