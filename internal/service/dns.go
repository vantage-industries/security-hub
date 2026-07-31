package service

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"security-hub/internal/auth"
	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
)

// DNSService covers the per-device domain observations and the trust/block decisions on them.
//
// "A device started resolving somewhere unfamiliar" is often the only signal an otherwise idle IoT
// device gives, which is why IsNew is tracked per (device, domain) rather than globally.
type DNSService struct {
	deps Deps
}

func NewDNSService(deps Deps) *DNSService { return &DNSService{deps: deps} }

var ErrDomainNotFound = errors.New("dns domain not found")

func (s *DNSService) List(ctx context.Context, filter repository.DNSDomainFilter, limit, offset int) ([]models.DNSDomain, int64, error) {
	return repository.ListDNSDomains(s.deps.DB.WithContext(ctx), filter, limit, offset)
}

func (s *DNSService) ListForDevice(ctx context.Context, deviceID string, limit, offset int) ([]models.DNSDomain, int64, error) {
	return repository.ListDeviceDomains(s.deps.DB.WithContext(ctx), deviceID, limit, offset)
}

// Trust marks a domain as expected for that device, clearing its "new" flag so it stops surfacing
// as something to review.
func (s *DNSService) Trust(ctx context.Context, id uint, actor auth.Actor) error {
	return s.mutate(ctx, id, actor, "dns.trust", repository.TrustDomain)
}

// Block prevents resolution. It is a separate permission from trust (CLAUDE.md 6.3) because it
// changes what the network does rather than only what the UI shows.
func (s *DNSService) Block(ctx context.Context, id uint, actor auth.Actor) error {
	return s.mutate(ctx, id, actor, "dns.block", repository.BlockDomain)
}

func (s *DNSService) Unblock(ctx context.Context, id uint, actor auth.Actor) error {
	return s.mutate(ctx, id, actor, "dns.unblock", repository.UnblockDomain)
}

// mutate is the shared load / apply / audit path. The three operations differ only in the
// repository call and the audit action, so they share everything else rather than diverging in how
// they report a missing row or what they record.
func (s *DNSService) mutate(ctx context.Context, id uint, actor auth.Actor, action string, apply func(*gorm.DB, uint) error) error {
	return database.Tx(ctx, s.deps.DB, func(txCtx context.Context, tx *gorm.DB) error {
		domain, err := repository.GetDNSDomain(tx, id)
		if err != nil {
			return translateNotFound(err, ErrDomainNotFound)
		}
		if err := apply(tx, id); err != nil {
			return translateNotFound(err, ErrDomainNotFound)
		}

		details, err := auth.CanonicalJSON(map[string]any{
			"domain": domain.Domain, "device_id": domain.DeviceID,
		})
		if err != nil {
			return err
		}
		_, err = s.deps.Audit.Append(txCtx, tx, auth.Entry{
			Action: action, ResourceType: "dns_domain", ResourceID: fmt.Sprint(id),
			Result: models.AuditSuccess, Details: details,
		}.WithActor(actor))
		return err
	})
}
