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
| Go packages | 21 |
| HTTP routes | 90 |
| GORM models | 24 |
| Permissions | 42, across 4 roles |
| Tests | 401 (~14.8k lines of test against ~22.7k of code) |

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
- **The device lifecycle, end to end.** `POST /devices/enroll` mints a per-device PSK, maps it to
  quarantine and returns the passphrase once with a scannable `WIFI:` QR payload; the reconciler
  writes it into `wpa_psk_file`; the device associates; a **device observer** turns hostapd's
  association table and dnsmasq's leases into MAC, session and lease rows; the operator approves it
  into its segment. Enrolment comes first by necessity, not by preference — hostapd will not admit
  a station whose passphrase is not already in the file, so a device cannot be "discovered".
  Generated keys are 12 typable characters, because someone enters them into a camera's setup app;
  an operator can supply their own for hardware that insists. Hardware that cannot pair without a
  vendor cloud gets a **narrow 15-minute startup grant** — DNS, NTP and HTTPS, never DoT — armed
  when the device first connects rather than when it was enrolled, because the clock should not
  run while the installer is still walking to the camera.
- **"Active devices" is three questions, answered separately.** `GET /devices` filters on `active`
  (administrative), `connected` (an open association, observed), and `seen_since` (historical).
  Most IoT hardware sleeps, so enabled-but-not-connected is the normal state, not a fault.
- **Desired-state reconciliation, both directions.** Transactions write intent and commit; a
  reconciler converges the firewall and the access point toward the database and records the
  result. No OS call ever runs inside a transaction, retries are free, and divergence is reported
  by `GET /firewall/status` instead of being silent. The observer is its mirror image and pulls
  fact back in — and it never writes intent, so a device can never reclassify itself.
- **Detection is the one loop allowed to act.** An IDS observer tails Suricata's `eve.json`, records
  each detection as an `Alert` attributed to the device holding the source address, and — at or
  above a configured severity — moves that device into quarantine through the *same*
  reclassification transaction an operator would use. Only the source is ever moved: acting on a
  destination match would isolate the device being scanned instead of the one misbehaving.
- **Vulnerability exposure, against live NVD.** The IDS reports what a device is *doing*; this
  reports what is publicly known about what it *is* — a camera that has never sent a suspicious
  packet can still be running firmware with a published advisory against it. A scan builds a phrase
  from the device's vendor and model, asks the National Vulnerability Database, and records what
  came back as `CVEFinding` rows keyed on `(device, cve_id)` so a rescan refreshes rather than
  duplicates, and an operator's acknowledgement or dismissal survives it.
  **The match carries no firmware version** — there is nowhere on a `Device` to record one — so
  every finding states what it compared (`match_basis`, `matched_on`) and reports exposure rather
  than proving it; dismissal is the honest counterpart, and it is an admin judgement.
  **Nothing here ever moves a device.** An advisory published overnight would otherwise quarantine
  the household by morning; the operator decides, and `POST /devices/:id/classify` is how.

### The OS layer

Ten interfaces in [internal/system](internal/system/system.go) — nine consumed through
`service.Deps`, plus `SecretProvider`, which feeds the auth layer's key material directly. Two
backends, chosen by `system.backend: mock | linux`; on a non-Linux host the factory always
returns mock.

`VulnerabilityCatalog` is the tenth, and the odd one: it touches no OS facility but **is the only
thing in the product that opens an outbound connection**, which is why it sits behind the same seam
an `nft` exec does. Its live implementation ([internal/system/nvd](internal/system/nvd/)) paces
itself to NVD's published budget — 5 requests per 30s unkeyed, 50 with a free API key — and never
bursts. It is selected by `cve.source: nvd | none` rather than by `system.backend`, because the same
client is correct on the appliance and on a laptop. The mock answers nothing and reports itself
unreachable, so the test suite never reaches the network and an unconfigured appliance says plainly
that it has checked nothing.

Real on **both** backends: `FirewallRenderer.Render` emits genuine nftables (filter + NAT) from
the database, device passphrases are real credentials from `crypto/rand`, and `OUIResolver.Lookup`
does a real longest-prefix match with locally-administered-bit detection.

A **resolver-log observer** turns dnsmasq's `log-queries` and `log-dhcp` output into `DNSDomain`
rows and `DeviceFingerprint` rows (DHCP options 55 and 60). Queries are attributed by current
lease, fingerprints by MAC — and the option lines name neither, only a transaction id shared with
the DHCP message that does. It writes facts and never intent: nothing it records moves a device.

Real on the **linux** backend ([internal/system/linux](internal/system/linux/)): the preflight
probe, `SystemController` (`/proc`-backed `Info`, plus `Reboot` and `FactoryReset` through
systemd), `ConnectedStations` (`hostapd_cli all_sta`), `ActiveLeases` (dnsmasq lease file),
`SuricataReader` (`systemctl show`, plus an `eve.json` tail for both detections and the engine's own
`rules_loaded`) and `ActiveWindows` (`ipset save`).

The **write** paths are real on the linux backend too, as of Steps 6–8: timed-access nft sets,
DHCP reservations, the rendered `wpa_psk_file` with its `reload_wpa_psk`, and
`FirewallRenderer.Apply`/`Rollback` with a dead-man switch. The appliance has run the applied
ruleset since the 2026-08-07 cutover, and a real device has walked the whole flow — enrol,
associate, observe, approve, window, lapse — as of 2026-08-15. Installation is reproducible from a
flash: the Yocto recipe carries the binary, units, config and the hostapd edits that used to be
hand-work. [SYSTEM-INTEGRATION.md](SYSTEM-INTEGRATION.md) is the record of how it got there.

### Not built, by decision

- **An offline CVE catalogue, and version-precise (CPE) matching.** Vulnerability data is worthless
  stale and there is no offline feed worth shipping, so this one feature — and only this one —
  needs the WAN. Everything else on the appliance, the entire administrative surface included, works
  with the uplink unplugged. Matching is vendor-and-model keywords, not CPE with version ranges,
  because nothing on a `Device` records firmware; the API reports that limit on every finding rather
  than papering over it.
- **IPv6 in the ruleset.** The renderer is IPv4-only (`ip saddr`, `lan_subnets`); on a v6-enabled
  uplink that bypasses every chain, not just NAT. Acceptable while the WAN is v4 — and the one skip
  that turns from "unbuilt" into "hole" the moment the uplink gains a v6 prefix, without anyone
  touching the code.
- **Audit retention.** `audit.retention_days` is declared, validated and read by nothing; retention
  is in practice forever. The job is more than a delete loop — `AuditLog.BeforeDelete` guards
  append-only on purpose, and truncating the tail breaks the hash chain unless it writes a
  checkpoint.
- **Suricata rules** are image configuration. The API reports the gap and writes no rule file.
- **Live events (SSE/WebSocket)** remain out of scope.

### Known gaps

- DNS interception catches **plain DNS only**; DoH and DoT never touch port 53.
- **The IDS has no ruleset loaded — an image concern, not an API one.** Alerts are produced now: an
  ingest loop tails `eve.json`, attributes each detection to the device holding the source address,
  and auto-quarantines at Suricata priority 1. But the appliance's engine reported `rules_loaded: 0`,
  so it inspects every packet against nothing and stays silent. Suricata's rules are image
  configuration, declared in the Yocto recipe like every other daemon's config; this API reads and
  reacts, and writes no rule file. What it does do is **report** the gap — `GET /system/status`
  carries `detection.rules_loaded` and the `suricata:rules` check next to the alert counts, because
  an empty alert list otherwise looks exactly like a quiet network.
- **The CVE path has not yet run against live NVD on the hub.** It is implemented and tested against
  a stubbed catalogue end to end, but the hardware verification is outstanding. The same
  empty-list trap applies and is reported the same way: `GET /cve/status` and the `cve:catalog`
  check separate *nothing found* from *nothing checked* from *the WAN was down*, and every device
  reports `scan.never_scanned` until a real scan succeeds against it.
- **Nothing classifies from evidence.** DNS observations and DHCP fingerprints are produced from
  dnsmasq's log, but nothing consumes them to pick a segment: `ClassifiedBy=auto_fingerprint` has
  no trigger, deliberately, because inferring a segment from evidence is a decision the operator
  makes at approval.
- **Guest hardware is visible but never a device.** The guest SSID has no per-device PSK by design,
  so guest hardware cannot be enrolled and the observer still refuses to invent device rows for the
  leases it sees. Those leases are now readable as what they are: `GET /wifi/guest/clients` projects
  them live — MAC, address, hostname, vendor — with no `device_id` and no persistence, and
  `GET /wifi/guest/credential` reveals the shared passphrase behind `wifi:guest_secret:read`. The
  guest radio itself is reported under `guest_radio{}` on `GET /wifi/settings` and, like the other
  radio, is never written: rotating the guest key means restarting a hostapd that also serves
  `VantageOS`, dropping every enrolled device. VID 20 is likewise not a reclassification
  target — `409 vlan_not_assignable`.
- A **static IP reservation and the address a device actually holds are the same row**
  (`IPLease.IsStatic` + `IPAddress`), so between setting a reservation and the device renewing into
  it, the database states an intent as a fact. The observer refuses to overwrite a reservation,
  which keeps intent intact but leaves device-scoped rules pointing at the reserved address for up
  to one lease time.
- **`VLAN.ClientIsolation` enforces nothing.** It is stored, exposed, PATCHable and audited, and
  no renderer or hostapd path reads it. Devices inside a segment can reach each other freely —
  which matters most in quarantine, where a device auto-quarantined by the IDS shares a bridge
  with one mid-onboarding. It cannot be fixed with hostapd `ap_isolate`: that is a BSS-level
  setting and the architecture puts every segment on one SSID, so enabling it would also isolate
  `trusted`, where phones must reach the NAS. The route is bridge-level — `br_netfilter` plus an
  `iifname X oifname X drop` per isolated segment — and it is a global, appliance-wide change
  that has not been made.
- A **setup or timed window is written against the address the device holds when it is granted.**
  If DHCP moves the device mid-window the rule goes stale and the grant silently stops working.
  Re-targeting is not automatic because a *reclassified* device's window is supposed to converge
  away rather than follow it, and the two cases are not yet distinguished.
- An **enrolment credential never expires.** A PSK minted for a device that is never installed sits
  in `wpa_psk_file` mapped to quarantine indefinitely; today only `DELETE /devices/:id/psk` removes
  it.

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

### Serving it on the appliance

```bash
make install-nginx
```

nginx terminates TLS and serves both halves from **one origin** — the PWA at `/`, the API
proxied at `/api/` — which is what keeps the session cookie on `SameSite=Lax` and CORS out of
production entirely. The configs are in [deploy/nginx](deploy/nginx/), and `generate-cert.sh`
produces a self-signed certificate with SANs for every address the firewall admits on 443.

The API binds `127.0.0.1` and is unreachable except through nginx. Because it now sits behind a
proxy, it trusts `X-Forwarded-For` from loopback only — private ranges are explicitly untrusted,
since every segment on this appliance is one.
