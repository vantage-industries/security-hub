package service

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

type IDSObserver struct {
	deps   Deps
	alerts *AlertService
	cfg    IDSConfig

	kick chan struct{}
	done chan struct{}

	mu        sync.Mutex
	watermark time.Time
	last      Ingestion
	lastErr   string
	started   bool
}

type IDSConfig struct {
	Interval           time.Duration
	Lookback           time.Duration
	MaxEvents          int
	AutoQuarantine     bool
	QuarantineSeverity models.Severity
}

func (c IDSConfig) withDefaults() IDSConfig {
	if c.Interval <= 0 {
		c.Interval = 15 * time.Second
	}
	if c.Lookback <= 0 {
		c.Lookback = 5 * time.Minute
	}
	if c.MaxEvents <= 0 {
		c.MaxEvents = 500
	}
	if !c.QuarantineSeverity.Valid() {
		c.QuarantineSeverity = models.SeverityCritical
	}
	return c
}

type Ingestion struct {
	At             time.Time
	EventsRead     int
	AlertsRecorded int
	Duplicates     int // already on record under the same EventKey
	Unattributed   int // recorded, but no current lease claims either address
	Ignored        int // flow, dns, http, stats — not detections
	Quarantined    int
	QuarantineErrs int
}

func (i Ingestion) Changed() bool {
	return i.AlertsRecorded > 0 || i.Quarantined > 0 || i.QuarantineErrs > 0
}

func NewIDSObserver(deps Deps, alerts *AlertService, cfg IDSConfig) *IDSObserver {
	return &IDSObserver{
		deps: deps, alerts: alerts, cfg: cfg.withDefaults(),
		kick: make(chan struct{}, 1),
		done: make(chan struct{}),
	}
}

func (o *IDSObserver) Start(ctx context.Context) error {
	if o.deps.Suricata == nil {
		slog.WarnContext(ctx, "ids: no suricata reader configured; no detection event will ever "+
			"be recorded")
		return nil
	}

	o.mu.Lock()
	o.started = true
	o.mu.Unlock()

	go o.run(ctx)
	o.Kick()
	return nil
}

func (o *IDSObserver) Stop(ctx context.Context) error {
	o.mu.Lock()
	started := o.started
	o.mu.Unlock()
	if !started {
		return nil
	}
	select {
	case <-o.done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("ids: did not stop before the deadline: %w", ctx.Err())
	}
}

func (o *IDSObserver) Kick() {
	select {
	case o.kick <- struct{}{}:
	default:
	}
}

func (o *IDSObserver) Last() (Ingestion, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.last, o.lastErr
}

func (o *IDSObserver) run(ctx context.Context) {
	defer close(o.done)

	ticker := time.NewTicker(o.cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-o.kick:
		case <-ticker.C:
		}

		ing, err := o.IngestOnce(ctx)

		o.mu.Lock()
		o.last = ing
		o.lastErr = ""
		if err != nil {
			o.lastErr = err.Error()
		}
		o.mu.Unlock()

		if err != nil {
			slog.WarnContext(ctx, "ids: ingest pass incomplete", "error", err)
			continue
		}
		if ing.Changed() {
			slog.InfoContext(ctx, "ids: recorded",
				"events_read", ing.EventsRead, "alerts_recorded", ing.AlertsRecorded,
				"duplicates", ing.Duplicates, "unattributed", ing.Unattributed,
				"quarantined", ing.Quarantined)
		}
	}
}

type quarantineCandidate struct {
	deviceID  string
	alertID   uint
	signature string
}

func (o *IDSObserver) IngestOnce(ctx context.Context) (Ingestion, error) {
	ing := Ingestion{At: nowUTC()}
	if o.deps.Suricata == nil {
		return ing, nil
	}

	events, err := o.deps.Suricata.RecentEvents(ctx, o.since(), o.cfg.MaxEvents)
	if err != nil {
		return ing, fmt.Errorf("read detection events: %w", err)
	}
	ing.EventsRead = len(events)
	if len(events) == 0 {
		return ing, nil
	}

	var candidates []quarantineCandidate
	err = database.Tx(ctx, o.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		alerts := make([]models.Alert, 0, len(events))
		addresses := make([]string, 0, 2*len(events))
		for _, event := range events {
			alert, ok := ParseIDSEvent(event)
			if !ok {
				ing.Ignored++
				continue
			}
			alerts = append(alerts, alert)
			addresses = append(addresses, alert.SrcIP, alert.DstIP)
		}
		if len(alerts) == 0 {
			return nil
		}

		byIP, err := repository.DevicesByCurrentLeaseIP(tx, addresses)
		if err != nil {
			return fmt.Errorf("attribute detection events: %w", err)
		}

		for i := range alerts {
			alert := &alerts[i]
			source, attributed := attribute(alert, byIP)
			if !attributed {
				ing.Unattributed++
			}

			recorded, err := repository.AppendAlertIfNew(tx, alert)
			if err != nil {
				return fmt.Errorf("record alert: %w", err)
			}
			if !recorded {
				ing.Duplicates++
				continue
			}
			ing.AlertsRecorded++
			if source && o.shouldQuarantine(*alert) {
				candidates = append(candidates, quarantineCandidate{
					deviceID: *alert.DeviceID, alertID: alert.ID, signature: alert.Signature,
				})
			}
		}

		for _, alert := range alerts {
			if !alert.Timestamp.After(ing.At) {
				o.advance(alert.Timestamp)
			}
		}
		return nil
	})
	if err != nil {
		return ing, err
	}

	o.quarantine(ctx, candidates, &ing)
	return ing, nil
}

func attribute(alert *models.Alert, byIP map[string]string) (source bool, attributed bool) {
	if id, ok := byIP[alert.SrcIP]; ok {
		alert.DeviceID = &id
		return true, true
	}
	if id, ok := byIP[alert.DstIP]; ok {
		alert.DeviceID = &id
		return false, true
	}
	return false, false
}

func (o *IDSObserver) shouldQuarantine(alert models.Alert) bool {
	return o.cfg.AutoQuarantine &&
		alert.DeviceID != nil &&
		alert.EventType != models.EventAnomaly &&
		alert.Severity.AtLeast(o.cfg.QuarantineSeverity)
}

func (o *IDSObserver) quarantine(ctx context.Context, candidates []quarantineCandidate, ing *Ingestion) {
	moved := make(map[string]bool, len(candidates))
	for _, c := range candidates {
		if moved[c.deviceID] {
			continue
		}
		moved[c.deviceID] = true

		device, err := repository.GetDevice(o.deps.DB.WithContext(ctx), c.deviceID)
		if err != nil {
			ing.QuarantineErrs++
			slog.WarnContext(ctx, "ids: could not load the device an alert implicates",
				"device_id", c.deviceID, "error", err)
			continue
		}
		if device.VLANID == models.VLANQuarantine {
			continue
		}

		reason := fmt.Sprintf("ids auto-quarantine: %s", c.signature)
		if _, err := o.alerts.AutoQuarantine(ctx, c.deviceID, c.alertID, reason); err != nil {
			ing.QuarantineErrs++
			slog.ErrorContext(ctx, "ids: auto-quarantine failed; the device is still in its "+
				"original segment", "device_id", c.deviceID, "alert_id", c.alertID, "error", err)
			continue
		}
		ing.Quarantined++
		slog.WarnContext(ctx, "ids: device auto-quarantined",
			"device_id", c.deviceID, "from_vlan", device.VLANID,
			"alert_id", c.alertID, "signature", c.signature)
	}
}

const reorderGrace = 30 * time.Second

func (o *IDSObserver) since() time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()

	floor := nowUTC().Add(-o.cfg.Lookback)
	if mark := o.watermark.Add(-reorderGrace); mark.After(floor) {
		return mark
	}
	return floor
}

func (o *IDSObserver) advance(ts time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if ts.After(o.watermark) {
		o.watermark = ts
	}
}
