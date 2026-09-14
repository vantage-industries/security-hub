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

type DNSService struct {
	deps Deps
	rec  *FirewallReconciler
}

func NewDNSService(deps Deps, rec *FirewallReconciler) *DNSService {
	return &DNSService{deps: deps, rec: rec}
}

var ErrDomainNotFound = errors.New("dns domain not found")

func (s *DNSService) List(ctx context.Context, filter repository.DNSDomainFilter, limit, offset int) ([]models.DNSDomain, int64, error) {
	return repository.ListDNSDomains(s.deps.DB.WithContext(ctx), filter, limit, offset)
}

func (s *DNSService) ListForDevice(ctx context.Context, deviceID string, limit, offset int) ([]models.DNSDomain, int64, error) {
	return repository.ListDeviceDomains(s.deps.DB.WithContext(ctx), deviceID, limit, offset)
}

func (s *DNSService) Trust(ctx context.Context, id uint, actor auth.Actor) error {
	return s.mutate(ctx, id, actor, "dns.trust", repository.TrustDomain)
}

func (s *DNSService) Block(ctx context.Context, id uint, actor auth.Actor) error {
	if err := s.mutate(ctx, id, actor, "dns.block", repository.BlockDomain); err != nil {
		return err
	}
	s.kick()
	return nil
}

func (s *DNSService) Unblock(ctx context.Context, id uint, actor auth.Actor) error {
	if err := s.mutate(ctx, id, actor, "dns.unblock", repository.UnblockDomain); err != nil {
		return err
	}
	s.kick()
	return nil
}

func (s *DNSService) kick() {
	if s.rec != nil {
		s.rec.Kick()
	}
}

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
