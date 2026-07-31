# DECISIONS.md — amendments to CLAUDE.md

`CLAUDE.md` is the specification. This file records every place where the spec is incomplete,
self-contradictory, or would not compile/run as written, together with the resolution that was
actually implemented. **Where this file and `CLAUDE.md` disagree, this file wins.**

Each amendment is numbered `A<n>` and cites the spec section it amends. Amendments are append-only:
if one is superseded, add a new entry rather than editing the old one.

Status legend: **applied** — implemented · **deferred** — out of scope this phase, recorded so it
is not silently forgotten.

---

## 0. Scope decisions taken by the product owner

| # | Decision |
|---|---|
| D1 | The `go-blueprint` scaffold is deleted, not adapted. Only the `slog` setup and graceful-shutdown block from the old root `main.go` survive, ported into `cmd/api/main.go`. |
| D2 | Test depth: thorough unit tests for the security core (auth, audit, OUI) plus one test per §13 acceptance criterion. CRUD handlers get smoke tests. E2E remains out of scope per §2. |
| D3 | Spec gaps are resolved as recorded below and logged here; the build does not block on per-gap review. |
| D4 | **In scope this phase:** a sixth policy profile `cloud_native_egress` (A34), firewall rollback (A13), factory reset **and hub reboot** (A24). |
| D5 | **Out of scope this phase:** ownership transfer (A23). `ownership.transfer` is therefore removed from §6.4's auditable-action list, and §6.3's owner-only "ownership transfer" matrix row is annotated "no route this phase". |

---

## 1. Frozen conventions

These cannot be derived from `CLAUDE.md` and must be identical across every package. They are
frozen as of Phase 0; changing one later means touching the whole tree.

| # | Convention |
|---|---|
| C1 | Module path is `security-hub`. Imports are `security-hub/internal/...`. §4's tree root `securityhub-api/` is a label, not the module name. |
| C2 | Our middleware package is `middleware`; Echo's is **always** imported as `echomw "github.com/labstack/echo/v4/middleware"`. Never the reverse, never another alias. |
| C3 | **Every repository method takes `db *gorm.DB` as its first parameter.** No repository ever closes over a package-level handle. See A38 — violating this deadlocks the process. |
| C4 | Handlers never return a `internal/models` type from `c.JSON`. Every response goes through `internal/dto`. |
| C5 | MAC normalisation and formatting live only in `internal/models/mac.go` (`NormalizeMAC`, `FormatMAC`). Ad-hoc `strings.ReplaceAll` on a MAC is forbidden. |
| C6 | Error codes are plain `const` strings declared in the handler file that returns them. There is no central code registry — it would serialise every handler agent on one file for no benefit. |
| C7 | `swag` is a module tool (`go tool swag`), pinned in `go.mod`. Nothing depends on a globally installed binary. |
| C8 | All timestamps are UTC. `gorm.Config.NowFunc` returns `time.Now().UTC()`; DTOs serialise RFC3339. |
| C9 | Repositories are **concrete types with package-level functions**, not interfaces. Services are tested against a real temp SQLite database rather than mocks, so a repository interface would be ceremony with no seam behind it — and a mocked repository cannot catch the deadlock C3 exists to prevent. The **system layer stays interfaces**: there the seam is real, since a second implementation replaces the mock. |
| C10 | `internal/dto` must not import `internal/models`. Conversion lives in the handler that owns the domain, so the dependency runs one way and a model type can never reach the wire by accident. |

---

## 2. Structural and build amendments

### A1 — Single entrypoint · §4, §11, §12 · applied
§4's tree lists both `cmd/api/` and a root `main.go`, but §11 (`swag init -g cmd/api/main.go`) and
§12 (`go run ./cmd/api`) both treat `cmd/api/main.go` as the entrypoint. The root `main.go` is an
editing artifact. **Resolution:** one entrypoint, `cmd/api/main.go`.

### A2 — `internal/server/` added to the §4 layout · §4 · applied
§4 lists `handlers/` and `middleware/` but nothing that constructs the Echo instance or registers
routes. Putting that in `cmd/api/main.go` makes it untestable and creates one file every handler
agent must edit. **Resolution:** `internal/server/` holds `server.go` (Echo construction, the
frozen middleware chain, `Start`/`Shutdown`) plus one `routes_<domain>.go` per domain.

### A3 — Echo middleware import alias · §4 · applied
`internal/middleware` collides with `github.com/labstack/echo/v4/middleware`. See C2.

### A4 — Module path · §4 · applied
See C1.

### A36 — `docs/` build ordering · §11 · applied
`/swagger/*` needs `_ "security-hub/docs"`, which does not exist until `swag init` runs, which
needs a compiling tree. **Resolution:** swag is a module tool (C7); annotations, the first
`swag init`, and the blank import land together as one atomic step in Phase 8, so the tree is
never left broken.

### A35 — `make seed-dev` must not create an owner · §9, §12, §14 · applied
§9 has `make seed-dev` create "four demo accounts (one per role)". An owner among them is exactly
the hardcoded fallback account §14 forbids, and it would make §13.3 unreproducible.
**Resolution:** `cmd/seeddev/main.go` behind `//go:build seeddev`, invoked as
`go run -tags seeddev ./cmd/seeddev`. It refuses unless `config.Environment == "development"`
**and** refuses when the users table is empty — bootstrap must have happened first. It therefore
creates only `admin`, `operator` and `viewer`, all with `MustChangePassword=true`. The owner only
ever comes from `POST /setup/bootstrap`.

### A41 — Central error handler · §10 · applied
Without a custom `echo.HTTPErrorHandler`, Echo's default `{"message": "..."}` leaks through on
bind failures, 404s and 405s, breaking §10's `{"error":{"code","message"}}` envelope on exactly
the paths nobody tests. **Resolution:** `internal/apierr/` provides the typed error and the
handler; `server.go` installs it.

### A42 — Validator wiring · §3, §6.1 · applied
§3 says validator/v10 is "wired into Echo" without saying how. **Resolution:**
`internal/middleware/validator.go` implements `echo.Validator` with custom tags `username`
(lowercase, 3–32, `[a-z0-9._-]`), `macaddr` and `cidr`, translating `validator.ValidationErrors`
into `{"error":{"code":"validation_failed","message":...,"fields":{...}}}`.

### A43 — `Cache-Control: no-store` · §10 · applied
Echo's `middleware.Secure` sets `X-Content-Type-Options`, `X-Frame-Options`, HSTS,
`Referrer-Policy` and CSP, but **not** `Cache-Control`. **Resolution:** a small custom middleware
sets `no-store` on responses to authenticated requests.

### A44 — MAC normalisation owner · §10, §13.12 · applied
See C5. §13.12's longest-prefix match depends on the exact normal form, so it cannot be
reimplemented per-package.

### A45 — Device key must not ship as a usable default · §6.2, §14 · applied
`config.yaml` carries a placeholder `secrets.device_key`. A known default key is weak even though
it is not an account credential. **Resolution:** config validation **refuses to start** when
`environment != development` and `device_key` is empty or still the shipped placeholder.
`TODO(system)` for hardware-bound derivation stays in `internal/system/mock/secret.go` (A17).

---

## 3. Data-model defects

### A5 — `PolicyProfile.Rules` fails `AutoMigrate` · §5.2 · applied
§5.2 declares `Rules []PolicyRule \`gorm:"constraint:OnDelete:CASCADE"\`` but `PolicyRule` names
its foreign key `ProfileID`, not `PolicyProfileID`. GORM's `guessRelation` builds the lookup names
`PolicyProfileID` / `PolicyProfileId` / `policy_profile_id`, finds none, and falls through
`reguessOrErr` to a hard schema error — there is no recovery path, so the server fails at startup.
**Resolution:** `gorm:"foreignKey:ProfileID;constraint:OnDelete:CASCADE"`.

### A6 — Nothing generates the UUID primary keys · §5.4 · applied
§5.4's `gorm.Model` + `ID string` pattern resolves correctly — the depth-0 `ID string` displaces
the embedded `Model.ID` and becomes the prioritized primary key, and no duplicate `id` column is
created. What §5.4 omits: a **string** primary key skips GORM's auto-increment path, so nothing
assigns a value. The first insert succeeds with `id = ''`; the second violates the primary key.
**Resolution:** `BeforeCreate` hooks on `Device`, `User` and `Session` assigning
`uuid.NewString()` when `ID == ""`, in `internal/models/hooks.go`, with a test asserting two
consecutive creates yield distinct non-empty IDs.

### A7 — `Device.VLAN` relation is correct, with an unstated consequence · §5.1, §3.2 · applied
`gorm:"foreignKey:VLANID;references:VID"` resolves to a `BelongsTo` with the FK
`devices.vlan_id → vlans.vid`. Because §3.2 enables `foreign_keys(1)`, AutoMigrate emits a **real**
constraint. **Consequence:** the seed must insert all 8 VLANs before any device, and the classify
service must reject a target VID that does not exist or has `IsDeployed = false` with
`409 vlan_not_deployed` rather than letting a raw constraint error surface.

### A8 — `OnDelete:CASCADE` on `Device` is currently inert · §5.1, §8 · applied
`DELETE /devices/:id` is a soft delete, so `DELETE FROM devices` never runs and nothing cascades.
`FirewallRule.DeviceID`, `DNSDomain.DeviceID` and `Alert.DeviceID` carry no FK at all.
**Resolution:** keep the constraints (correct for a future hard delete) and implement deletion in
the service layer — soft-delete the device, set `IPLease.IsCurrent = false`, close open
`DeviceSession`s, disable device-scoped `FirewallRule`s, revoke the PSK.

### A9 — Unique indexes survive soft delete · §5.1, §6.1 · applied
`Device.PSKID`, `DeviceMAC.MAC` and `User.Username` are unique and persist after soft delete, so
re-onboarding the same hardware or reusing a username fails with a raw SQLite constraint error.
**Resolution:** hard-delete `DeviceMAC` rows on device deletion; on user soft-delete rewrite
`Username` to `<name>#deleted#<uuid>`. §6.4 already denormalises `ActorUsername` into the audit
log, so history is preserved.

### A18 — `FirewallRule.UpdatedAt` added · §5.2, §5.4 · applied
§5.4 asserts the plain-uint-PK models never had generic timestamps, but §5.2's `FirewallRule`
declares `CreatedAt`. §8 has `PATCH /firewall/rules/:id` and §6.4 audits `firewall.rule_update`,
with no `UpdatedAt` to record it. **Resolution:** add `UpdatedAt time.Time`. Deletion stays hard;
the trail lives in `audit_logs`.

### A21 — `FirewallRule.DstZone` added · §5.2 · applied
`PolicyRule` has `DstZone` (`internet|vlan:10|any`); `FirewallRule` has only `DstIP`/`DstDomain`,
so materialising `DstZone=internet` is lossy and `DstIP=""` is ambiguous with "any".
**Resolution:** add `DstZone string` mirroring `PolicyRule`, keeping `DstIP` for resolved
addresses. This is also what makes A19's field-by-field deviation diff possible.

---

## 4. Models the spec requires but never declares

### A10 — `DevicePSK` · §5.1, §7, §8 · applied
§8 has `POST /devices/:id/psk/rotate` and `DELETE /devices/:id/psk`; §7 has `RevokePSK(pskID)`.
Two problems: after revocation there is no legal value for `PSKID` (`""` satisfies `not null` but
the second revoked device collides on the unique index), and rotation has nowhere to record the
previous PSK ID. **Resolution:** new model
`DevicePSK{ID uint; DeviceID string; PSKID string uniqueIndex; Status string; CreatedAt; RevokedAt *time.Time; RevokedReason string}`,
and `Device.PSKID` becomes `*string \`gorm:"uniqueIndex"\`` — SQLite treats NULLs as distinct in a
unique index, so any number of revoked devices coexist.
**The PSK secret itself is never persisted:** `GeneratePSK` returns it, the handler returns it
once, nothing writes it to the database or a log (§6.4, §13.14).

### A10b — `GeneratePSK` returns the PSK ID · §7 · applied
§7 declares `GeneratePSK(ctx, deviceID) (psk string, err error)`, which returns the secret but not
the identifier the caller must persist — leaving `DevicePSK.PSKID` (A10) and `Device.PSKID` with
no value to store, and `RevokePSK(pskID)` with no way to learn its argument.
**Resolution:** the signature becomes
`GeneratePSK(ctx, deviceID) (psk string, pskID string, err error)`. The secret is returned to the
handler exactly once and never persisted; only `pskID` reaches the database.

### A11 — `TOTPUsage` · §6.2 · applied
§6.2 requires accepted TOTP codes to be stored briefly to reject replay, but declares no model.
**Resolution:** `TOTPUsage{ID uint; UserID string; Step int64; UsedAt time.Time}` with
`uniqueIndex(UserID, Step)`. Store the **time step** (`unix/30`), never the code. Insert inside the
same transaction as the login/confirm success: the unique-constraint violation *is* the replay
rejection, which makes it atomic and free of a TOCTOU window. Rows older than two steps are pruned
opportunistically.

### A12 — `SetupToken`, and second-bootstrap behaviour · §6.2, §6.5 · applied
§6.2 says the setup token is "stored hashed" but declares no model, and nothing says what
`POST /setup/bootstrap` does once a user exists — leaving that open is a takeover path.
**Resolution:** `SetupToken{ID uint; TokenHash string uniqueIndex; CreatedAt; ExpiresAt *time.Time; ConsumedAt *time.Time}`.
On every boot, if `count(users) == 0`, invalidate all unconsumed tokens and mint a fresh one — a
token printed to a console the attacker never saw must not stay valid across reboots. Compare with
`subtle.ConstantTimeCompare`. Consume atomically inside the bootstrap transaction. Once
bootstrapped, the endpoint returns **409 `setup_already_completed`**.

### A13 — `FirewallGeneration` and the rollback route · §7, §6.4, §8 · applied (D4)
§7 declares `Apply() (generation int, err error)` and `Rollback(generation)`, and §6.4 audits
`firewall.rollback`, but §8 has no rollback route and nothing persists a generation.
**Resolution:** add `POST /firewall/rollback { generation }` `[firewall:apply]` and
`FirewallGeneration{ID uint; Generation int uniqueIndex; AppliedAt; AppliedBy *string; RuleCount int; Checksum string; RenderedRuleset string}`,
so apply/preview/rollback are coherent and the mock is deterministic across restarts.

---

## 5. IAAA contradictions

### A14 — The CSRF token cannot be served as specified · §6.2, §6.5 · applied
§6.2 stores only `Session.CSRFTokenHash`; §6.5 requires `GET /auth/session` to return
`csrf_token`. A hash is one-way, so the plaintext is unrecoverable. The tempting wrong fix — put
the plaintext in the `CSRFTokenHash` column — silently defeats the field.
**Resolution:** **derive** the token instead of storing it:
`csrf = base64url(HMAC-SHA256(serverCSRFKey, sessionID || ":" || csrfEpoch))`, with
`serverCSRFKey` from `system.SecretProvider` (A17). `CSRFTokenHash` is kept as the SHA-256 of the
derived value for defence in depth, and `Session.CSRFEpoch uint` is added so §6.2's rotation is a
counter bump. **Sub-amendment:** `POST /auth/login` also returns `csrf_token`, otherwise a client
cannot make its first POST without an extra round trip.

### A15 — The unauthenticated allowlist is too small · §6.3, §6.5 · applied
§6.3 lists `/healthz`, `/setup/*`, `/auth/login`, `/swagger/*`, but §6.5 declares
`POST /auth/recovery` (a forgot-password flow, unauthenticated by definition) and
`GET /auth/password-policy`, which §6.2 says the client previews — i.e. on the login and bootstrap
screens, where no session exists. **Resolution:** the allowlist is `/healthz`, `/setup/*`,
`/auth/login`, `/auth/recovery`, `/auth/password-policy`, `/swagger/*`. Both additions get per-IP
rate limiting and audit entries; `/auth/recovery` returns the generic `invalid_credentials` on
every failure mode.

### A16 — Two different allowlists, and their ordering · §6.2, §13.3 · applied
§6.2(1) exempts only `GET /setup/status` and `POST /setup/bootstrap` from the setup gate, which
would 503 `/healthz` and `/swagger/*`; §13.3 exempts all four. **Resolution:** implement §13.3's
superset, since §13 is the acceptance criterion. This set is **distinct** from A15's, so they are
two separate middlewares, and **`SetupGate` must run before `Authenticated`** — on a fresh
database `/auth/login` returns 503, not 401.

### A17 — `SecretProvider` interface added · §6.2, §7, §13.13 · applied
§6.2 places two `TODO(system)` markers in logic that naturally lives in `internal/auth/`, but
§13.13 requires that grep to come back empty for `internal/auth/`. **Resolution:** a seventh
system interface, `internal/system/secret.go`:
```go
type SecretProvider interface { DeviceKey(ctx context.Context, purpose string) ([]byte, error) }
```
with `internal/system/mock/secret.go` deriving via HKDF from config and carrying the
`TODO(system)` marker. `internal/auth` consumes only the interface. This also supplies A14's
`serverCSRFKey`. The GPIO setup-token re-arm becomes `TODO(hardening)`.

### A27 — Explicit role-management predicate, and last-owner protection · §6.3 · applied
§6.3 demands the admin escalation rule be "an explicit check, not an emergent property of the
matrix". Separately, nothing in the spec prevents the last owner being disabled, demoted or
deleted — which would make the appliance permanently unadministrable, directly against §6.2's own
reasoning about lockouts as a DoS vector. **Resolution:** one function,
`auth.CanManage(actor Role, targetCurrent, targetNew Role) error`, applied on `POST /users`,
`PATCH /users/:id`, `POST /users/:id/password-reset`, `POST /users/:id/disable` and
`DELETE /users/:id`, plus two guards: nobody changes their own role, and the last **active** owner
cannot be disabled, deleted or demoted.

### A27b — `device:delete` is absent from the §6.3 matrix · §6.3 · applied
§6.3 declares `PermDeviceDelete` in the constant list and §8 has `DELETE /devices/:id`, but the
role→permission table never places it in any row — so no role would hold it and the route would be
unreachable. **Resolution:** grant it to `admin` and above, alongside the other destructive device
operations (`device:psk:*`, `device:static_ip:manage`). Operator keeps `device:update` and
`device:classify` but cannot delete, which matches the table's shape for every other destructive
capability.

### A27c — `system:admin` permission added · §6.3, §6.4 · applied (D4)
Factory reset and reboot (A24) need a permission bit; §6.3 declares none because the routes did
not exist. **Resolution:** add `PermSystemAdmin`, held by `owner` only. The bit alone is never
sufficient — both handlers additionally require the actor to be the owner and re-authenticate with
password (and TOTP when enabled).

### A28 — `mfa_required` login response · §6.5 · applied
§6.5 leaves undefined whether a partial-auth cookie is issued. With none, the client resends all
three fields and Argon2id runs twice (2 × 19 MiB on a Pi). **Resolution:** no partial cookie — the
client resends `username`, `password` and `totp_code`. A request failing *only* on `totp_code`
increments `FailedLoginCount` exactly once and returns the generic `invalid_credentials`,
indistinguishable from a bad password. `mfa_required: true` is emitted only after the password
verifies; that disclosure is unavoidable and accepted.

### A29 — Brute-force storage and ordering · §6.2 · applied
Echo's `RateLimiter` takes a single rate per store, so §6.2's 10/min **and** 60/hour needs two
stacked instances. Both are in-memory and reset on restart. Separately, the constant-time-floor
padding must be applied **inside the handler, after** the rate limiter — otherwise padding becomes
a DoS amplifier. **Resolution:** two stacked `RateLimiterWithConfig` middlewares on `/auth/login`
and `/auth/recovery`, keyed by `c.RealIP()`; padding is a single deferred sleep-to-floor helper in
`internal/auth`. The in-memory limitation is `TODO(hardening)`.

### A30 — Echo's built-in CSRF middleware is unusable · §6.2 · applied
Echo's `middleware.CSRF` is a cookie-based double-submit with its own `_csrf` cookie. §6.2 requires
the header to match **the session's** CSRF token. Using the built-in would pass §13.5's
"missing header → 403" test while providing no session binding at all — session A's token would
validate on session B. **Resolution:** hand-written `internal/middleware/csrf.go` that reads the
session from context (so it runs **after** `Authenticated`), compares `X-CSRF-Token` against the
derived value (A14) with `subtle.ConstantTimeCompare`, exempts `GET`/`HEAD`/`OPTIONS`, and returns
`403 csrf_token_invalid`.

### A31 — Audit hash chain: ID assignment and byte-stable serialisation · §6.4 · applied
§6.4 defines `Hash` over `ID`, which SQLite assigns on insert — so inserting first and hashing
afterwards would require an `UPDATE` on `audit_logs`, contradicting §6.4's append-only rule.
**Resolution:** assign the ID explicitly. `Append` takes a package mutex, joins or opens a
transaction, reads `SELECT id, hash FROM audit_logs ORDER BY id DESC LIMIT 1`, sets
`ID = last.ID + 1` and `PrevHash = last.Hash` (64 × `'0'` at genesis), computes the hash, then
issues one INSERT. Safe because §3.2 pins `SetMaxOpenConns(1)`.
**Second requirement:** the hash input must be **byte-stable across a database round-trip**, or
`GET /audit/verify` returns `valid:false` on untampered data. The serialisation is fixed as:
fields joined by `\x1f`; `ID` via `strconv.FormatUint`; `Timestamp.UTC().Format(time.RFC3339Nano)`;
nil `*string` as `""`; and `Details` as canonical JSON.

The concrete byte-stability hazards, none of which are obvious:
- **Timestamp precision.** The value that goes into the hash must be the value that comes back out
  of SQLite. Hash the stored representation, and always in UTC (convention C8) — a row written by
  a process in another zone must verify identically.
- **HTML escaping.** `encoding/json` escapes `<`, `>` and `&` as `<`, `>`, `&` by
  default. A `Details` payload containing a hostname or user agent with `&` therefore serialises
  differently depending on whether the encoder has `SetEscapeHTML(false)`. Fix one setting.
- **Re-marshalling.** `Details` is hashed and stored as a string. Verification must hash the
  **stored string verbatim**, never re-marshal the parsed object — round-tripping through
  `map[string]any` turns integers into floats and rewrites number formatting.

Map key ordering is *not* a hazard: `encoding/json` sorts map keys. Struct field order is the
declaration order and equally stable. The canonicalisation exists for the three reasons above.

### A39 — Argon2id PHC details · §6.2 · applied
§6.2 fixes the parameters and the PHC layout but not the base64 variant.
**Resolution:** `base64.RawStdEncoding` (unpadded) for both salt and hash, matching the reference
implementation. Reject any string whose prefix is not `$argon2id$` or whose `v=` is not 19, and
**clamp `m`/`t`/`p` on parse** — a crafted stored hash with `m=4GiB` is an OOM DoS.
Additionally, for a nonexistent username the login handler still runs one Argon2id verification
against a fixed dummy PHC string; otherwise §6.2's timing floor is the only defence and
enumeration becomes measurable the moment that floor is misconfigured.

### A40 — Audit `Details` allow-list · §6.4, §13.14 · applied
§6.4 mandates allow-list redaction but gives no field list. **Resolution:** one helper,
`audit.Diff(before, after any, allow []string) string`, with a per-resource allow-list —
`device`: display_name, notes, vlan_id, classification, classified_by, is_active,
onboarding_state · `user`: username, email, full_name, role, status, must_change_password ·
`vlan`: display_name, client_isolation, policy_profile_id · `firewall_rule` and `wifi`: all
fields. Never reflect over a whole struct.

---

## 6. API-surface amendments

### A19 — `GET /firewall/deviations` semantics · §8 · applied
"Rules diverging from the profile preset" admits three readings. **Resolution:** return all three:
```json
{ "added":    [FirewallRuleDTO],
  "modified": [{ "rule": {}, "policy_rule": {}, "changed_fields": ["action","dst_port"] }],
  "removed":  [{ "policy_rule": {}, "vlan_id": 10 }],
  "total": 0 }
```
`added` = `Origin in (user, ids_auto)`; `modified` = `Origin=profile` rows whose
Priority/Direction/Protocol/DstPort/DstZone/DstDomain/Action/Enabled differ from the `PolicyRule`
at `OriginRef`; `removed` = preset rules with no enabled materialised counterpart.

### A20 — Internet windows, and the canonical active-rule predicate · §5.2, §7, §8 · applied
**Grant**, in one transaction: resolve the device's `IPLease` where `IsCurrent = true`
(409 `no_active_lease` if none); insert
`FirewallRule{Scope:"device", DeviceID, Origin:user, Direction:"egress", DstZone:"internet", Action:accept, ExpiresAt:now+minutes, Enabled:true}`;
call `IpsetManager.GrantInternetWindow(lease.IPAddress, ttl)`; audit
`device.internet_window_grant`. **Revoke:** disable the rule, call `RevokeInternetWindow`, audit.
**One canonical predicate** — `enabled = 1 AND (expires_at IS NULL OR expires_at > :now)` — is used
by `Render()`, by `GET /firewall/rules` (default) and by deviations, exposed as
`repository.ActiveFirewallRules(db, now, filter)`. `?include_expired=true` returns history. Nothing
deletes expired rows ("the kernel enforces expiry"), so without this predicate
`GET /firewall/preview` would emit long-dead rules and §13.11 would drift from reality.

### A22 — Onboarding is a projection over `Device` · §8, §9 · applied
§8 has `/onboarding/pending` and `/onboarding/:id/approve|reject`, but no `Onboarding` model
exists. **Resolution:** `:id` is a `Device.ID` UUID.
- `pending` := `vlan_id = 5 AND classified_at IS NULL AND is_active = true AND deleted_at IS NULL`.
  `ClassifiedAt IS NULL` is the only existing field separating never-classified from
  IDS-quarantined, since the IDS path sets both `ClassifiedBy` and `ClassifiedAt`.
- `approve` := the §8 reclassification service with `ClassifiedBy=user`, plus `display_name`.
- `reject` := **no field exists to express this**, so a rejected device would reappear in `pending`
  forever. Add `Device.OnboardingState` (`pending|approved|rejected`, default `pending`) rather
  than overloading `IsActive`, which §9 reserves for the history view. Reject sets `rejected`,
  revokes the PSK and audits `onboarding.reject`.
- `GET /quarantine` := everything with `vlan_id = 5`, so the two lists are disjointly defined
  rather than accidentally identical.

### A23 — Ownership transfer · §6.3, §6.4, §6.5 · **deferred** (D5)
§6.3's matrix and §6.4's audit list both reference ownership transfer, but §6.5 declares no route.
Deferred by product decision. `ownership.transfer` is removed from the auditable-action list so no
dangling action invites an invented endpoint. If added later:
`POST /users/:id/transfer-ownership`, owner only, re-auth with password + TOTP, promotes the
target, demotes the caller to `admin`, revokes the caller's sessions.

### A24 — Factory reset and hub reboot · §6.4, §8 · applied (D4)
§6.4 audits `system.factory_reset` with no route in §8, and there is no reboot capability at all.
**Resolution:** add an eighth system interface,
`SystemController { FactoryReset(ctx) error; Reboot(ctx) error }`, mocked in
`internal/system/mock/systemctl.go`. Routes: `POST /system/factory-reset` and
`POST /system/reboot`, both **owner only**, both requiring re-authentication (password + TOTP when
enabled) in the request body, both audited (`system.factory_reset`, `system.reboot`). Per §14 the
mock never invokes a real system command.

### A25 — `DELETE /sessions/:id` permission · §6.3, §6.5 · applied
§6.5 lists it under "own sessions"; §6.3 defines `session:revoke_any`. **Resolution:** allowed
unconditionally when `Session.UserID == caller.ID`; otherwise requires `PermSessionRevokeAny`.
Returns **404, not 403**, when the session belongs to someone else and the caller lacks the
permission — otherwise session IDs are enumerable.

### A26 — `POST /api/v1/roles` · §6.5 · applied
§6.5 marks it "not implemented; roles are static". **Resolution:** register it returning
`501 not_implemented`, so the contract is explicit in OpenAPI rather than an undocumented 404.
`GET /roles` serves the in-code role→permission matrix.

### A37 — `GET /system/status` shape · §8 · applied
Undefined by the spec. **Resolution:** aggregate the mock system layer —
`{ version, uptime_seconds, database:{path,size_bytes,ok}, services:{suricata, hostapd:{ok,connected_stations}, dhcp:{ok,active_leases}}, counts:{devices,active_devices,quarantined,unacknowledged_alerts,firewall_rules}, firewall:{last_generation,applied_at} }`.

---

## 7. Seed amendments

### A32 — `WiFiSettings` singleton must be seeded · §5.3, §8, §9 · applied
§9's list omits it, so `GET /wifi/settings` would 404 on a fresh database.
**Resolution:** seed `ID=1` — SSID `SecurityHub`, `wpa2_wpa3_mixed`, `PMFEnabled=true`,
`PMFRequired=false`, `MinPSKEntropy=20`, `Band=dual`. `PATCH` always targets `ID=1`.

### A33 — Firewall rules must be seeded · §8, §13.11 · applied
§9 seeds no `FirewallRule` rows, so `GET /firewall/preview` and `/firewall/deviations` would both
be trivially empty and §13.11 untestable. **Resolution:** the seed invokes the **same
materialisation service** used by `POST /devices/:id/classify` across every deployed VLAN's
profile, then adds 2–3 `Origin=user` rules and one `Origin=ids_auto` rule with a future
`ExpiresAt`. Reusing the service rather than hand-writing rows is what actually proves §8's
"Do not duplicate this logic".

### A34 — A sixth policy profile · §9 · applied (D4)
§9's five profiles cannot cover seven deployed VLANs: VLAN 30 (`cloud_native` — "devices requiring
vendor cloud") matches none of them, since `iot_strict` is offline-oriented and `cam_no_internet`
is wrong by name. **Resolution:** add `cloud_native_egress`. §9's "5 built-in policy profiles" is
amended to 6. The VLAN→profile mapping is fixed in one place:

| VID | Profile |
|---|---|
| 5 | `quarantine_lockdown` |
| 10 | `trusted_open` |
| 20 | `guest_internet_only` |
| 30 | `cloud_native_egress` |
| 40 | `cam_no_internet` |
| 50 | `iot_strict` |
| 60 | `trusted_open` |
| 99 | `NULL` (`IsDeployed = false`) |

---

## 8. Cross-cutting

### A38b — the system layer needs the transaction too · §3.2, §7, §8 · applied
Convention C3 protects the repositories by making every function take `db *gorm.DB`. It cannot
reach the **system layer**: §7 declares those interfaces without a handle — `Apply(ctx)`,
`Lookup(ctx, mac)` — so an implementation that touches the database has nowhere to receive the
caller's transaction and keeps its own instead.

That is a live deadlock, not a theoretical one. §8 step 4 calls `FirewallRenderer.Apply` **inside**
the reclassification transaction, and onboarding resolves a vendor through `OUIResolver.Lookup`
inside the same one. With `SetMaxOpenConns(1)` the second handle blocks on the connection pool
forever — no error, no timeout, the request simply hangs. **Reads deadlock exactly as readily as
writes**, so this is not limited to `Apply`.

**Resolution:** the transaction travels on the context.
- `database.Tx`'s callback signature becomes `func(ctx context.Context, tx *gorm.DB) error`, and the
  context it receives carries the transaction handle. Passing the *outer* context to a system call
  reintroduces the bug, which is why the callback is handed a new one rather than reusing its own
  argument.
- `database.FromContext(ctx, fallback)` returns the carried handle, or `fallback` outside a
  transaction — so the seed and reconciler still work with a plain context.
- **Every database-touching system implementation resolves its handle through `FromContext` and
  never closes over one.** Currently `mock.FirewallRenderer` and `mock.OUIResolver`.

§7's declared signatures stay untouched, which matters: they are the contract a real implementation
will have to satisfy.

Beyond not hanging, this buys atomicity — a failed reclassification no longer leaves an orphan
`FirewallGeneration` row claiming a ruleset was applied when it was not.

`internal/system/mock/tx_test.go` covers each entry point inside a transaction **under a deadline**,
because a regression here produces silence rather than a wrong answer, and an undeadlined test would
hang the suite instead of failing it.

### A38c — no cursor-based iterators anywhere · §3.2, §6.4 · applied
A repository function that holds an open `sql.Rows` and invokes a callback per row is the same
deadlock in a different shape: the cursor occupies the only connection, so a callback that touched
the database would block the walk against itself. Such an iterator was removed from
`internal/repository/audit.go`. `auth.VerifyChain` reads in bounded batches instead, which keeps the
memory ceiling a cursor was meant to provide without holding the connection across caller code.

### A46 — GORM mangles unknown initialisms in column and table names · §5 · applied
GORM's naming strategy knows a short list of initialisms (`ID`, `API`, `URI`, …) and splits
everything else character by character. The spec's field names hit this repeatedly:

| Field / type | GORM's name | Corrected to |
|---|---|---|
| `VLAN.VID` | `v_id` | `vid` |
| `VLAN.SubnetCIDR` | `subnet_c_id_r` | `subnet_cidr` |
| `DeviceMAC.OUIVendor` | `o_ui_vendor` | `oui_vendor` |
| `OUIVendor` (table) | `o_ui_vendors` | `oui_vendors` |
| `WiFiSettings` (table) | `wi_fi_settings` | `wifi_settings` |

Two of these are actively harmful rather than merely ugly. §7 calls the table `oui_vendors`, and
`subnet_c_id_r` would have shipped in a released schema, where renaming a column needs a migration
SQLite barely supports (§3.3). The mangling is invisible in Go — it appears only in generated DDL —
so it surfaces as a runtime `no such column` the first time anyone writes SQL against the field.
That is exactly how it was found: `mock.FirewallRenderer.Render` ordered by `vid`.

**Resolution:** explicit `gorm:"column:..."` tags and `TableName()` methods on the affected models,
plus `internal/models/schema_test.go`, which fails on any identifier containing a single-character
segment and pins the names hand-written SQL depends on. The test matters more than the fix: without
it the next field with an initialism reintroduces the problem silently.

### A47 — `Save` on a preloaded struct reverts foreign keys · §5.1, §8 · applied
GORM writes a belongs-to foreign key back from the loaded association. Both read paths preload
(`GetDevice` → `VLAN`, `GetVLAN` → `PolicyProfile`), so a plain `Save` of a struct fetched earlier
silently restores the *old* FK value.

The consequences are not subtle. In the reclassification flow, updating a device's display name
after `SetClassification` reverted `vlan_id` to the previous segment — the device reported success
while staying exactly where it was. `PATCH /vlans/:vid` would have been worse: changing
`policy_profile_id` is what that endpoint is *for*, and the stale preloaded profile would have
reverted it every time.

**Resolution:** `UpdateDevice` and `UpdateVLAN` use `db.Omit(clause.Associations).Save(...)`. The
preloaded association is a read projection; the foreign key is owned by the call that sets it
(`SetClassification`) or by the explicit field assignment. Covered by
`TestClassifyAppliesAllFiveSteps`, which asserts the device is actually in the target VLAN
afterwards rather than trusting the returned result.

### A38 — `SetMaxOpenConns(1)` deadlocks on nested DB calls · §3.2, §8 · applied
§3.2 mandates a single connection; §8's reclassification is one transaction spanning device, lease,
firewall-rule and audit writes. If any repository method inside that transaction reaches for the
package-level `*gorm.DB` instead of the `tx` handle, it blocks forever on the connection pool with
**no error and no timeout** — the request simply hangs. **Resolution:** convention C3, plus a
request context deadline so a mistake surfaces as a 504 rather than a hang. The §13.10 test runs
under a 5-second context deadline for exactly this reason.
