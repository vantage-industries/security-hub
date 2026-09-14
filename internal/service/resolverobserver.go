package service

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/repository"
	"security-hub/internal/system"
)

const resolverLookback = 5 * time.Minute

const resolverLimit = 2000

func (o *DeviceObserver) recordResolverObservations(ctx context.Context, obs *Observation) error {
	if o.deps.Resolver == nil {
		return nil
	}

	since := nowUTC().Add(-resolverLookback)
	logged, err := o.deps.Resolver.Observations(ctx, since, resolverLimit)
	if err != nil {
		return fmt.Errorf("read resolver log: %w", err)
	}
	if len(logged.Queries) == 0 && len(logged.Fingerprints) == 0 {
		return nil
	}

	return database.Tx(ctx, o.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		byIP, err := o.devicesByLeaseAddress(tx, logged.Queries)
		if err != nil {
			return err
		}
		for _, q := range logged.Queries {
			deviceID, ok := byIP[q.ClientIP]
			if !ok {
				obs.UnattributedQueries++
				continue
			}
			if err := repository.RecordDomainQuery(tx, deviceID, q.Domain, q.At); err != nil {
				return fmt.Errorf("record domain %s: %w", q.Domain, err)
			}
			obs.DomainsRecorded++
		}

		for _, f := range logged.Fingerprints {
			device, err := repository.DeviceForMAC(tx, f.MAC)
			if err != nil {
				obs.UnattributedFingerprints++
				continue
			}
			score := ScoreFingerprint(f.Source, f.Value)
			added, err := repository.RecordFingerprint(tx, device.ID, f.Source, f.Value, score.Confidence, f.At)
			if err != nil {
				return fmt.Errorf("record fingerprint %s: %w", f.Source, err)
			}
			if added {
				obs.FingerprintsRecorded++
			}
		}
		return nil
	})
}

func (o *DeviceObserver) devicesByLeaseAddress(tx *gorm.DB, queries []system.DNSQuery) (map[string]string, error) {
	ips := make([]string, 0, len(queries))
	for _, q := range queries {
		ips = append(ips, q.ClientIP)
	}
	byIP, err := repository.DevicesByCurrentLeaseIP(tx, ips)
	if err != nil {
		return nil, fmt.Errorf("resolve client addresses: %w", err)
	}
	return byIP, nil
}

func (o *DeviceObserver) logResolverProblem(ctx context.Context, err error) {
	slog.WarnContext(ctx, "observer: could not read resolver observations; "+
		"device state is unaffected", "error", err)
}
