# SecurityHub API

Central security node for IoT networks in a smart home. Runs on a Raspberry Pi under
**VantageOS** (custom Yocto Linux) and is **router, access point and IDS/IPS in one box** — there
is no separate router in the architecture.

The organising idea is **network segmentation with a quarantine-first flow**: every new device
lands in the quarantine VLAN, is fingerprinted, and is then classified — automatically or by the
user — into its target segment. The same reclassification path is reused by Suricata to isolate a
device that starts behaving suspiciously.

Two decisions shape everything else:

- **Device identity is anchored to a per-device PSK, not a MAC address.** MAC randomisation breaks
  MAC-anchored identity. One onboarding SSID plus `hostapd` with `wpa_psk_file` and
  `dynamic_vlan=2` assigns the VLAN from the PSK. SSID-per-VLAN is forbidden — it breaks
  reclassification.
- **The database is the source of truth; the firewall ruleset is a rendered artifact.** The
  orchestrator generates the ruleset from the database and applies it atomically. Never the
  reverse.

Companion documents: [CLAUDE.md](CLAUDE.md) is the full specification and the agent brief.
[SYSTEM-INTEGRATION.md](SYSTEM-INTEGRATION.md) is the live plan for the OS-integration phase.

---

## State of the build

| | |
|---|---|
| Go packages | 18 |
| HTTP routes | 80 |
| GORM models | 21 |
| Permissions | 36, across 4 roles |
| Tests | 161 (~7.3k lines of test against ~13.4k of code) |

### Real, final, and not scaffolding

- **The whole IAAA layer.** Argon2id in PHC format (OWASP params, tuned for a Pi), opaque
  server-side sessions (not JWT — immediate revocation matters more than statelessness here),
  CSRF, TOTP with single-use recovery codes, per-account and per-IP brute-force resistance,
  constant-floor login timing.
- **No default credentials, anywhere.** A fresh appliance answers `503 setup_required` on every
  route until `POST /setup/bootstrap` runs with a one-time token printed to the console —
  obtaining it requires physical or serial access. Shipping a default password is the most
  exploited weakness in consumer IoT, and this product exists to argue against it.
- **Tamper-evident audit log.** Hash-chained, append-only, with `GET /audit/verify` reporting the
  first broken ID. Credentials, tokens, TOTP secrets and PSKs are redacted by allow-list.
- **The full REST surface**, DTOs separate from models, OpenAPI 3 via swaggo, seed data.
- **Reclassification** as one transaction shared by onboarding, user action and IDS quarantine —
  they differ only in actor and `ClassifiedBy`.

### Mocked

Everything touching the OS, behind eight interfaces in [internal/system](internal/system/system.go)
(seven consumed through `service.Deps`, plus `SecretProvider` feeding the auth layer's key
material). Three are already real: `FirewallRenderer.Render` emits genuine nftables text from the
database, `HostapdManager.GeneratePSK` produces real 256-bit entropy, and `OUIResolver.Lookup`
performs a real longest-prefix match with locally-administered-bit detection. The rest return
plausible synthetic data.

The Linux backend currently returns the mock set, so selecting it changes nothing yet, on purpose.

### Known gaps

- Side effects still run inside the DB transaction. Harmless against mocks, wrong against real
  hardware — the fix (desired-state reconciliation) is Step 5 of the integration plan.
- The rendered ruleset is **IPv4-only** (`ip saddr`, `lan_subnets`). On a v6-enabled uplink that
  bypasses every chain, not just NAT — it needs its own step before production.
- DNS interception catches **plain DNS only**; DoH and DoT never touch port 53.
- Suricata EVE parsing, real OUI ingest, and live events (SSE/WebSocket) are all out of the
  mockup phase by design.

---

## Running it

```bash
make run
```

Creates `securityhub.db`, runs AutoMigrate and the seed, and prints the one-time setup token.
Swagger UI is at `/swagger/`. Configuration is `config.yaml`, with every key overridable as
`SECURITYHUB_<SECTION>_<KEY>` — e.g. `SECURITYHUB_SERVER_PORT=18080`.

Demo accounts for exercising the permission matrix in the frontend (development only, refuses to
run otherwise):

```bash
make seed-dev
```

### Cross-compiling for the appliance

```bash
make arm
```

`GOOS=linux GOARCH=arm64 CGO_ENABLED=0`. This succeeding is the proof that no CGO-dependent
library has crept in — which is why the SQLite driver is `github.com/glebarez/sqlite`
(pure Go, via `modernc.org/sqlite`) and **not** `gorm.io/driver/sqlite`, which wraps
`mattn/go-sqlite3` and would mean fighting the bitbake toolchain. Run it after every dependency
addition: catching this now is free, catching it during Yocto packaging is not.

The `linux` build files are invisible to a macOS build, so `make arm` is also the only thing that
actually compiles the OS-integration layer. `go test ./...` alone does not.

### Frontend development

The API is CORS-configured for `localhost:5173` and `localhost:3000` with credentials. A dev proxy
putting frontend and API on one origin is cleaner than cross-origin cookies — otherwise the browser
requires `SameSite=None; Secure`. In production the PWA is served from the hub, so it is
same-origin anyway.
