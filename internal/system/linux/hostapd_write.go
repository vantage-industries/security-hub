//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"

	"security-hub/internal/models"
	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

func (h *Hostapd) RegisterPSK(ctx context.Context, deviceID, passphrase string) (string, error) {
	if err := validatePassphrase(passphrase); err != nil {
		return "", err
	}
	pskID, err := system.NewPSKID()
	if err != nil {
		return "", err
	}

	h.mu.Lock()
	h.pending[pskID] = passphrase
	h.mu.Unlock()

	slog.InfoContext(ctx, "hostapd: psk registered, pending placement",
		"device_id", deviceID, "psk_id", pskID)
	return pskID, nil
}

func (h *Hostapd) Deauthenticate(ctx context.Context, mac string) error {
	addr, err := models.NormalizeMAC(mac)
	if err != nil {
		return fmt.Errorf("deauthenticate %q: %w", mac, err)
	}
	if _, err := h.run.Run(ctx, runner.Command{
		Path: hostapdCliPath,
		Args: h.cliArgs("deauthenticate", models.FormatMAC(addr)),
	}); err != nil {
		return fmt.Errorf("deauthenticate %s: %w", models.FormatMAC(addr), err)
	}
	return nil
}

func (h *Hostapd) SyncAssignments(ctx context.Context, assignments []system.PSKAssignment) error {
	if h.pskFilePath == "" {
		return errors.New("no wpa_psk_file configured (system.paths.hostapd_psk_file)")
	}

	existing, err := os.ReadFile(h.pskFilePath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read wpa_psk_file: %w", err)
	}
	secrets := ParsePSKFile(string(existing))

	h.mu.Lock()
	defer h.mu.Unlock()
	for id, psk := range h.pending {
		secrets[id] = psk
	}
	placed := make([]string, 0, len(h.pending))

	entries := make([]PSKEntry, 0, len(assignments))
	for _, a := range assignments {
		passphrase, ok := secrets[a.PSKID]
		if !ok {
			h.warnOnce(ctx, a.PSKID, "hostapd: no passphrase for assignment", "vid", a.VLANID)
			continue
		}
		entries = append(entries, PSKEntry{PSKID: a.PSKID, VLANID: a.VLANID, Passphrase: passphrase})
		placed = append(placed, a.PSKID)
	}

	skipped := make(map[string]struct{})
	rendered := RenderPSKFile(entries, func(pskID string, reason error) {
		skipped[pskID] = struct{}{}
		h.warnOnce(ctx, pskID, "hostapd: psk entry skipped", "reason", reason)
	})
	if string(existing) == rendered {
		return nil
	}

	if err := writeFileAtomic(h.pskFilePath, []byte(rendered), 0o600); err != nil {
		return err
	}

	if _, err := h.run.Run(ctx, runner.Command{
		Path: hostapdCliPath,
		Args: h.cliArgs("reload_wpa_psk"),
	}); err != nil {
		return fmt.Errorf("reload wpa_psk_file: %w", err)
	}

	for _, id := range placed {
		if _, bad := skipped[id]; bad {
			continue
		}
		delete(h.pending, id)
	}

	slog.InfoContext(ctx, "hostapd: assignments synced", "entries", len(entries)-len(skipped))
	return nil
}

func (h *Hostapd) warnOnce(ctx context.Context, pskID, msg string, args ...any) {
	if _, warned := h.warnedPSK[pskID]; warned {
		return
	}
	h.warnedPSK[pskID] = struct{}{}
	args = append([]any{"psk_id", pskID}, args...)
	slog.WarnContext(ctx, msg+"; the device cannot associate until its PSK is rotated", args...)
}
