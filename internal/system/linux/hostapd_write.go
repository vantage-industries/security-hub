//go:build linux

package linux

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"

	"github.com/google/uuid"

	"security-hub/internal/system"
	"security-hub/internal/system/runner"
)

const pskEntropyBytes = 32

func (h *Hostapd) GeneratePSK(ctx context.Context, deviceID string) (string, string, error) {
	buf := make([]byte, pskEntropyBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate PSK entropy: %w", err)
	}
	psk := base64.RawURLEncoding.EncodeToString(buf)
	pskID := uuid.NewString()

	h.mu.Lock()
	h.pending[pskID] = psk
	h.mu.Unlock()

	slog.InfoContext(ctx, "hostapd: psk minted, pending placement", "device_id", deviceID, "psk_id", pskID)
	return psk, pskID, nil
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
			if _, warned := h.warnedMissing[a.PSKID]; !warned {
				h.warnedMissing[a.PSKID] = struct{}{}
				slog.WarnContext(ctx, "hostapd: no passphrase for assignment; the device cannot "+
					"associate until its PSK is rotated", "psk_id", a.PSKID, "vid", a.VLANID)
			}
			continue
		}
		entries = append(entries, PSKEntry{PSKID: a.PSKID, VLANID: a.VLANID, Passphrase: passphrase})
		placed = append(placed, a.PSKID)
	}

	rendered, err := RenderPSKFile(entries)
	if err != nil {
		return err
	}
	if err == nil && string(existing) == rendered {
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
		delete(h.pending, id)
	}

	slog.InfoContext(ctx, "hostapd: assignments synced", "entries", len(entries))
	return nil
}
