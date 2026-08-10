package service

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/system"
)

// resolverLookback bounds how far back a pass reads. Comfortably more than the observe interval,
// so a slow or skipped tick loses nothing, and small enough that a restart does not replay a
// week of a log that may have been rotated underneath us.
const resolverLookback = 5 * time.Minute

// resolverLimit caps how much one pass ingests. A device under a scan can emit thousands of
// lookups a minute; recording all of them would turn one observation pass into a long write
// transaction on a database with a single connection.
const resolverLimit = 2000

// recordResolverObservations turns what dnsmasq logged into DNSDomain and DeviceFingerprint rows.
//
// This is observation, not intent: it writes facts about devices that already exist and never
// creates a device, moves one between segments, or bumps the desired generation. A name a device
// resolved is evidence for an operator deciding where it belongs — it is not the decision, and
// nothing here classifies anything.
//
// Attribution differs by signal, because the log gives different handles: a query carries the
// client address, so it resolves through the current lease; a DHCP fingerprint carries the MAC,
// so it resolves through DeviceMAC. Anything that resolves to no device is counted and dropped,
// never recorded against a guess.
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
			added, err := repository.RecordFingerprint(tx, device.ID, f.Source, f.Value, f.At)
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

// devicesByLeaseAddress maps the client addresses seen in the log to the devices currently
// holding them. Only current leases count: an address reassigned to another device would
// otherwise credit one device's lookups to whoever held the address before it.
func (o *DeviceObserver) devicesByLeaseAddress(tx *gorm.DB, queries []system.DNSQuery) (map[string]string, error) {
	wanted := make(map[string]bool, len(queries))
	ips := make([]string, 0, len(queries))
	for _, q := range queries {
		if q.ClientIP == "" || wanted[q.ClientIP] {
			continue
		}
		wanted[q.ClientIP] = true
		ips = append(ips, q.ClientIP)
	}
	if len(ips) == 0 {
		return nil, nil
	}

	var leases []models.IPLease
	if err := tx.Scopes(repository.CurrentLease).
		Where("ip_address IN ?", ips).Find(&leases).Error; err != nil {
		return nil, fmt.Errorf("resolve client addresses: %w", err)
	}

	out := make(map[string]string, len(leases))
	for _, l := range leases {
		out[l.IPAddress] = l.DeviceID
	}
	return out, nil
}

func (o *DeviceObserver) logResolverProblem(ctx context.Context, err error) {
	// A resolver-log failure never fails the pass. The station and lease reads are what keep
	// device state current, and losing DNS observation must not cost them.
	slog.WarnContext(ctx, "observer: could not read resolver observations; "+
		"device state is unaffected", "error", err)
}
