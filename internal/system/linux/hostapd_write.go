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

// pskEntropyBytes is 256 bits of crypto/rand, base64url-encoded into a passphrase well inside
// WPA's 63-character limit.
const pskEntropyBytes = 32

// GeneratePSK mints a credential and holds it until the next SyncAssignments writes it out.
//
// Nothing is written here on purpose. This runs inside the caller's rotation transaction, where
// a file write and a hostapd reload would hold the single database connection and could leave
// the access point ahead of a rolled-back database. The secret lives in memory until the
// reconciler places it, and is handed to the caller exactly once regardless.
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

	// The identifier is safe to log; the secret is not, and never appears in a log line, an
	// argv, or the database.
	slog.InfoContext(ctx, "hostapd: psk minted, pending placement", "device_id", deviceID, "psk_id", pskID)
	return psk, pskID, nil
}

// SyncAssignments renders the wpa_psk_file from the given set and reloads hostapd.
//
// Passphrases come from two places: the existing file, which is the only store for credentials
// already issued, and the pending map for ones minted since the last pass. An assignment whose
// secret is in neither is skipped with a warning rather than dropped silently — that device
// cannot associate, and the operator needs to know to rotate it.
//
// The file is written 0600: it holds every device credential on the appliance.
func (h *Hostapd) SyncAssignments(ctx context.Context, assignments []system.PSKAssignment) error {
	if h.pskFilePath == "" {
		return errors.New("no wpa_psk_file configured (system.paths.hostapd_psk_file)")
	}

	existing, err := os.ReadFile(h.pskFilePath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read wpa_psk_file: %w", err)
	}
	secrets := ParsePSKFile(string(existing))

	// Held across the entry loop below because warnedMissing is read and written there too.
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
			// Warn once per identifier. This is a durable condition, not an event: a PSK with
			// no passphrase — a seeded placeholder, or one whose secret was lost to a crash
			// before it reached the file — stays that way until someone rotates it. Repeating
			// the warning on every convergence pass would bury the failures that are new.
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
		return nil // nothing changed; do not churn the access point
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

	// Only drop a pending secret once it is durably in the file and hostapd has taken it.
	// Clearing earlier would lose a credential to a failed write with nothing left to retry.
	for _, id := range placed {
		delete(h.pending, id)
	}

	slog.InfoContext(ctx, "hostapd: assignments synced", "entries", len(entries))
	return nil
}
