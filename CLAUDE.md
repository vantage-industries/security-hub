# CLAUDE.md — SecurityHub API

> Instructions for the coding agent. For agents expecting `AGENTS.md`, copy this file
> under that name.

---

## 1. Product context

**SecurityHub** is a central security node for IoT networks in smart home environments.
It runs on a Raspberry Pi under **VantageOS** (a custom Yocto Linux distribution) and acts
as **router, access point and IDS/IPS simultaneously** — there is no separate router in the
architecture. Routing, VLANs, hostapd, firewall and DHCP are all handled by the hub itself.

The core concept is **network segmentation with a quarantine-first flow**: every new device
first lands in the quarantine VLAN, gets fingerprinted, and is then classified — automatically
or by the user — into its target segment. The same reclassification mechanism is later reused
by Suricata to automatically isolate devices that start behaving suspiciously.

All identifiers, field names, API contracts, error codes, log messages and documentation are
in **English**. The product targets international markets; user-facing localisation happens in
the frontend, never in the backend or the database.

### Network segments

VLAN ID matches the third octet of the addressing scheme.

| VID | Name | Subnet | Purpose |
|-----|------|--------|---------|
| 5 | quarantine | 192.168.5.0/24 | New and suspicious devices |
| 10 | trusted | 192.168.10.0/24 | Phones, laptops, NAS |
| 20 | guest | 192.168.20.0/24 | Guests, internet-only access |
| 30 | cloud_native | 192.168.30.0/24 | Devices requiring vendor cloud |
| 40 | cam | 192.168.40.0/24 | IP cameras |
| 50 | iot | 192.168.50.0/24 | Offline / hybrid IoT |
| 60 | services | 192.168.60.0/24 | Home Assistant, local services |
| 99 | management | 192.168.99.0/24 ⚠️ | **Reserved, not deployed** (`is_deployed = false`) |

⚠️ On the deployed appliance the WAN uplink (`eth0`) holds `192.168.99.254/24`, so segment 99 as
addressed collides with it. Harmless while `is_deployed = false` — the renderer builds
`@lan_subnets` from deployed VLANs only — but either the segment or the WAN must be renumbered
before this one is ever brought up.

### Locked architectural decisions — do not change

1. **Device identity is anchored to a per-device PSK, not to a MAC address.**
   MAC randomisation breaks MAC-anchored identity. A single onboarding SSID plus `hostapd`
   with `wpa_psk_file` and `dynamic_vlan=2` assigns the VLAN based on the PSK.
2. **SSID-per-VLAN is forbidden** — it breaks the reclassification flow. A device is moved
   between segments by changing the VLAN its PSK maps to, which only works while every
   segment shares one SSID.

   **Approved exception: a second, guest-only SSID on its own radio.** The deployed appliance
   runs `VantageOS-Setup` on `wlan1` (the Alfa card) carrying the whole per-device-PSK scheme,
   and `VantageOS-Guest` on `wlan0` for visitors who get a printed password. This is not
   SSID-per-VLAN: the guest SSID maps to exactly one segment, is never a reclassification
   target, and is physically separated onto a second radio. The rule stands for every other
   segment.
3. **The database is the source of truth; nftables is a rendered artifact.**
   The orchestrator generates the ruleset from the database and applies it atomically.
   Never the other way around.
4. **Firewall rules carry a distinguishable origin** (`profile` / `user` / `ids-auto`),
   because the UI must show deviation from the preset and automatic rules must expire.

---

## 2. Scope of this phase

Build a **working API mockup** — the complete HTTP surface for every product capability,
so the PWA frontend can be developed in parallel and the feature list can be finalised.

**This is not throwaway code.** Structure, models, the API contract and the entire identity
and access layer are final. Only the operating-system integration layer is stubbed.

| In scope | Out of scope |
|---|---|
| GORM models + AutoMigrate | Real `nft` and `hostapd` write invocations |
| Full REST surface | Suricata EVE JSON parsing |
| **Complete IAAA implementation (§6) — real, not stubbed** | Real IEEE OUI file ingestion |
| DTOs + validation | External identity providers (LDAP, OIDC, SAML) |
| Static seed data | Frontend |
| System-layer interfaces + mock implementations | E2E tests |
| OpenAPI 3 via swaggo | Live event simulation, SSE, WebSockets |

---

## 3. Stack

| Concern | Choice | Notes |
|---|---|---|
| Language | Go 1.22+ | |
| HTTP | `github.com/labstack/echo/v4` | |
| ORM | `gorm.io/gorm` | |
| SQLite driver | **`github.com/glebarez/sqlite`** | **NOT** `gorm.io/driver/sqlite` — see §3.1 |
| Config | `github.com/spf13/viper` | `config.yaml` + environment overrides |
| API docs | `github.com/swaggo/swag` + `github.com/swaggo/echo-swagger` | |
| UUID | `github.com/google/uuid` | |
| Validation | `github.com/go-playground/validator/v10` | wired into Echo |
| Password hashing | `golang.org/x/crypto/argon2` | pure Go, see §6.2 |
| TOTP | `github.com/pquerna/otp` | pure Go |

Every dependency must be pure Go. Any library requiring CGO is disqualified regardless of
its merits — see §3.1.

### 3.1 SQLite driver — pure Go is mandatory

The default `gorm.io/driver/sqlite` wraps `mattn/go-sqlite3` and therefore requires CGO.
The binary is ultimately cross-compiled into a Yocto image for ARM, where CGO means fighting
the bitbake toolchain. `github.com/glebarez/sqlite` is a drop-in replacement backed by
`modernc.org/sqlite` (pure Go): identical GORM API, a single static binary, no system
dependencies.

### 3.2 Database initialisation — pragmas are mandatory

**Foreign keys are disabled by default in SQLite.** Without `foreign_keys(1)`, GORM relations
declared with `ON DELETE CASCADE` silently do nothing.

```go
dsn := "file:" + cfg.Database.Path +
    "?_pragma=foreign_keys(1)" +
    "&_pragma=journal_mode(WAL)" +
    "&_pragma=busy_timeout(5000)" +
    "&_pragma=synchronous(NORMAL)"

db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{
    NowFunc: func() time.Time { return time.Now().UTC() },
})

sqlDB, _ := db.DB()
sqlDB.SetMaxOpenConns(1) // TODO(migrations): revisit once a connection pool is introduced
                         // (SQLite allows a single writer)
```

### 3.3 Migrations

`db.AutoMigrate(...)` is sufficient for this phase.

`// TODO(migrations):` switch to versioned migrations (goose or atlas) before Stage 3.
Rationale: SQLite has very limited `ALTER TABLE` support, GORM AutoMigrate cannot drop
columns and does not handle `CHECK` constraints — relevant for `firewall_rules`, where
`scope` determines which foreign key must be populated. Enforce that invariant in the
service layer for now.

---

## 4. Directory layout

```
securityhub-api/
├── cmd/api/main.go
├── internal/
│   ├── config/          # viper, Config struct
│   ├── database/        # connection, pragmas, AutoMigrate
│   ├── models/          # GORM structs (§5, §6)
│   ├── dto/             # request/response types — SEPARATE from models
│   ├── repository/      # data access
│   ├── service/         # domain logic, state-transition validation
│   ├── handlers/        # Echo handlers + swaggo annotations
│   ├── auth/            # IAAA: hashing, sessions, TOTP, RBAC, audit  (§6)
│   ├── middleware/      # CORS, request ID, logger, authn, authz, CSRF, rate limit
│   ├── system/          # OS-layer INTERFACES (§7)
│   │   ├── firewall.go
│   │   ├── hostapd.go
│   │   ├── dhcp.go
│   │   ├── suricata.go
│   │   ├── window.go
│   │   ├── oui.go
│   │   └── mock/        # implementations returning synthetic data
│   └── seed/            # bootstrap data
├── docs/                # swag-generated — never edit by hand
├── config.yaml
├── Makefile
└── go.mod
```

---

## 5. Domain data model

Enums as named types, never bare strings.

```go
type Classification string

const (
    ClassQuarantine  Classification = "quarantine"
    ClassTrusted     Classification = "trusted"
    ClassGuest       Classification = "guest"
    ClassCloudNative Classification = "cloud_native"
    ClassCam         Classification = "cam"
    ClassIoT         Classification = "iot"
    ClassServices    Classification = "services"
)

type ClassifiedBy string

const (
    ByUser            ClassifiedBy = "user"
    ByAutoFingerprint ClassifiedBy = "auto_fingerprint"
    ByIDSQuarantine   ClassifiedBy = "ids_quarantine"
)

type RuleOrigin string

const (
    OriginProfile RuleOrigin = "profile"
    OriginUser    RuleOrigin = "user"
    OriginIDSAuto RuleOrigin = "ids_auto"
)

type RuleAction string

const (
    ActionAccept RuleAction = "accept"
    ActionDrop   RuleAction = "drop"
    ActionReject RuleAction = "reject"
)

type Severity string

const (
    SeverityInfo     Severity = "info"
    SeverityLow      Severity = "low"
    SeverityMedium   Severity = "medium"
    SeverityHigh     Severity = "high"
    SeverityCritical Severity = "critical"
)

// Implementation additions (all in internal/models/enums.go): FirewallRule.Scope and
// PolicyRule/FirewallRule.Direction are the named types RuleScope (vlan|device) and Direction
// (egress|ingress|inter_vlan) rather than bare strings; OnboardingState
// (pending|approved|rejected) tracks the onboarding decision on Device; PSKStatus
// (active|revoked) tracks DevicePSK rows. Every enum carries a Valid() method.
```

### 5.1 Devices

```go
type Device struct {
    gorm.Model                                                       // CreatedAt, UpdatedAt, DeletedAt (soft delete) — see §5.4
    ID             string         `gorm:"primarykey;type:text"`      // UUID, overrides gorm.Model's uint ID
    PSKID          *string        `gorm:"uniqueIndex"`               // identity anchor; nil after
                                                                      // DELETE /devices/:id/psk —
                                                                      // revocation demands nullability
    DisplayName    string                                            // user-assigned label
    VendorName     string                                            // from OUI or fingerprint
    ModelName      string                                            // device hardware model, e.g. "C200"
                                                                      // NOTE: named ModelName, not Model — an
                                                                      // embedded gorm.Model occupies the field
                                                                      // name "Model"; a sibling field with the
                                                                      // same name is a compile error, not a
                                                                      // silent override
    VLANID         uint           `gorm:"not null;index"`
    Classification Classification `gorm:"not null;index"`
    ClassifiedBy   ClassifiedBy   `gorm:"not null"`
    ClassifiedAt   *time.Time
    OnboardingState OnboardingState `gorm:"not null;default:pending;index"` // drives /onboarding
    FirstSeen      time.Time      `gorm:"not null"`
    LastSeen       *time.Time
    IsActive       bool           `gorm:"not null;default:true"`
    Notes          string

    VLAN         VLAN                `gorm:"foreignKey:VLANID;references:VID"`
    MACs         []DeviceMAC         `gorm:"constraint:OnDelete:CASCADE"`
    Leases       []IPLease           `gorm:"constraint:OnDelete:CASCADE"`
    Sessions     []DeviceSession     `gorm:"constraint:OnDelete:CASCADE"`
    Fingerprints []DeviceFingerprint `gorm:"constraint:OnDelete:CASCADE"`
    PSKs         []DevicePSK         `gorm:"constraint:OnDelete:CASCADE"`
}

// PSK lifecycle history. Rotation and revocation need somewhere to record the credential that
// used to identify the device; only identifiers are stored, never the secret itself.
type DevicePSK struct {
    ID       uint   `gorm:"primaryKey"`
    DeviceID string `gorm:"not null;index"`
    PSKID    string `gorm:"uniqueIndex;not null"`

    Status        PSKStatus `gorm:"not null;index"`
    CreatedAt     time.Time `gorm:"not null"`
    RevokedAt     *time.Time
    RevokedReason string // rotated|revoked|onboarding_rejected|device_deleted
}

type DeviceMAC struct {
    ID           uint      `gorm:"primaryKey"`
    DeviceID     string    `gorm:"not null;index"`
    MAC          string    `gorm:"uniqueIndex;not null"` // normalised: aabbccddeeff
    IsRandomized bool      `gorm:"not null;default:false"`
    OUIVendor    string                                  // empty when IsRandomized
    FirstSeen    time.Time `gorm:"not null"`
    LastSeen     *time.Time
}

type IPLease struct {
    ID         uint      `gorm:"primaryKey"`
    DeviceID   string    `gorm:"not null;index:idx_lease_current"`
    MAC        string    `gorm:"not null"`
    IPAddress  string    `gorm:"not null"`
    VLANID     uint      `gorm:"not null"`
    IsStatic   bool      `gorm:"not null;default:false"` // DHCP reservation
    IsCurrent  bool      `gorm:"not null;default:true;index:idx_lease_current"`
    LeaseStart time.Time `gorm:"not null"`
    LeaseEnd   *time.Time
}

type DeviceSession struct {
    ID             uint      `gorm:"primaryKey"`
    DeviceID       string    `gorm:"not null;index:idx_session_device"`
    MAC            string    `gorm:"not null"`
    VLANID         uint      `gorm:"not null"`
    ConnectedAt    time.Time `gorm:"not null;index:idx_session_device,sort:desc"`
    DisconnectedAt *time.Time
    DisconnectCode *int      // 802.11 reason code
}

type DeviceFingerprint struct {
    ID         uint      `gorm:"primaryKey"`
    DeviceID   string    `gorm:"not null;index"`
    Source     string    `gorm:"not null"` // dhcp_opt55|dhcp_opt60|mdns|ssdp|tls_ja4|http_ua
    Value      string    `gorm:"not null"`
    Confidence float64
    ObservedAt time.Time `gorm:"not null"`
}
```

### 5.2 Network and policy

```go
type VLAN struct {
    VID             uint   `gorm:"primaryKey"`
    Name            string `gorm:"uniqueIndex;not null"` // stable machine key
    DisplayName     string `gorm:"not null"`             // English default label
    SubnetCIDR      string `gorm:"not null"`
    GatewayIP       string `gorm:"not null"`
    DHCPPoolStart   string
    DHCPPoolEnd     string
    ClientIsolation bool   `gorm:"not null;default:true"`
    PolicyProfileID *uint
    IsDeployed      bool   `gorm:"not null;default:false"`

    PolicyProfile *PolicyProfile
}

type PolicyProfile struct {
    ID          uint   `gorm:"primaryKey"`
    Name        string `gorm:"uniqueIndex;not null"`
    Description string
    IsBuiltin   bool   `gorm:"not null;default:false"` // built-ins cannot be deleted
    Rules       []PolicyRule `gorm:"constraint:OnDelete:CASCADE"`
}

// Rule template — materialised into FirewallRule
type PolicyRule struct {
    ID        uint       `gorm:"primaryKey"`
    ProfileID uint       `gorm:"not null;index"`
    Priority  int        `gorm:"not null"`
    Direction string     `gorm:"not null"` // egress|ingress|inter_vlan
    DstZone   string                       // internet|vlan:10|any
    Protocol  string                       // tcp|udp|icmp|""
    DstPort   *int
    DstDomain string
    Action    RuleAction `gorm:"not null"`
    Comment   string
}

// Rules actually enforced
type FirewallRule struct {
    ID         uint       `gorm:"primaryKey"`
    Scope      RuleScope  `gorm:"not null;index"` // vlan|device
    VLANID     *uint      `gorm:"index"`
    DeviceID   *string    `gorm:"index"`
    Origin     RuleOrigin `gorm:"not null;index"`
    OriginRef  *uint                              // PolicyRule.ID when Origin=profile
    Priority   int        `gorm:"not null"`
    Direction  Direction  `gorm:"not null"`
    Protocol   string
    DstZone    string                             // carried over from the PolicyRule template —
                                                  // the renderer needs the symbolic zone
                                                  // (internet|vlan:N|any), not just a raw DstIP
    DstIP      string
    DstPort    *int
    DstDomain  string
    Action     RuleAction `gorm:"not null"`
    ExpiresAt  *time.Time `gorm:"index:idx_fw_active"` // internet window / auto-quarantine
    Enabled    bool       `gorm:"not null;default:true;index:idx_fw_active"`
    Comment    string
    CreatedAt  time.Time
    UpdatedAt  time.Time
}

// Every ruleset application is recorded, so POST /firewall/apply can return a durable
// generation number and Rollback(generation) has something to replay.
type FirewallGeneration struct {
    ID              uint      `gorm:"primaryKey"`
    Generation      int       `gorm:"uniqueIndex;not null"`
    AppliedAt       time.Time `gorm:"not null;index:idx_fwgen_applied,sort:desc"`
    AppliedBy       *string   // User.ID; null when applied by the system
    RuleCount       int
    Checksum        string
    RenderedRuleset string `gorm:"type:text"`
}
```

`ExpiresAt` maps onto a kernel set with a native timeout: the database holds intent, the kernel
enforces expiry. (Specified as an `ipset`; the deployed appliance has no ipset and declares one
nft timeout set per segment instead. The division of labour is unchanged — see §7.)

**Invariant to enforce in the service layer** (later a `CHECK` constraint):
`Scope="vlan"` ⇒ `VLANID != nil`; `Scope="device"` ⇒ `DeviceID != nil`.

### 5.3 Events, DNS, OUI, WiFi

```go
type Alert struct {
    ID              uint      `gorm:"primaryKey"`
    Timestamp       time.Time `gorm:"not null;index:idx_alert_ts,sort:desc"`
    EventType       string    `gorm:"not null"`  // alert|anomaly|scan|dns_new_domain
    Severity        Severity  `gorm:"not null;index"`
    SignatureID     *int
    Signature       string
    Category        string
    DeviceID        *string   `gorm:"index"`
    SrcIP           string
    DstIP           string
    DstPort         *int
    Protocol        string
    Acknowledged    bool      `gorm:"not null;default:false;index"`
    AcknowledgedAt  *time.Time
    AcknowledgedBy  *string                      // User.ID
    IsFalsePositive bool      `gorm:"not null;default:false"`
    AutoQuarantined bool      `gorm:"not null;default:false"`
    RawPayload      string    `gorm:"type:text"` // raw EVE JSON

    Device *Device
}

type DNSDomain struct {
    ID         uint      `gorm:"primaryKey"`
    DeviceID   string    `gorm:"not null;index:idx_dns_dev_domain,unique"`
    Domain     string    `gorm:"not null;index:idx_dns_dev_domain,unique"`
    QueryCount int       `gorm:"not null;default:1"`
    FirstSeen  time.Time `gorm:"not null"`
    LastSeen   time.Time `gorm:"not null"`
    IsNew      bool      `gorm:"not null;default:true;index"`
    IsTrusted  bool      `gorm:"not null;default:false"`
    IsBlocked  bool      `gorm:"not null;default:false"`
}

type OUIVendor struct {
    Prefix    string `gorm:"primaryKey"` // hex, no separators
    PrefixLen int    `gorm:"primaryKey"` // 24|28|36
    Vendor    string `gorm:"not null"`
    Registry  string `gorm:"not null"`   // MA-L|MA-M|MA-S
}

type WiFiSettings struct {
    ID            uint   `gorm:"primaryKey"`
    SSID          string `gorm:"not null"`
    SecurityMode  string `gorm:"not null"` // wpa2|wpa3|wpa2_wpa3_mixed
    PMFEnabled    bool   `gorm:"not null;default:true"` // 802.11w
    PMFRequired   bool   `gorm:"not null;default:false"`
    MinPSKEntropy int    `gorm:"not null;default:20"`
    Channel       int
    Band          string // 2_4|5|dual
    UpdatedAt     time.Time
}
```

### 5.4 Timestamp convention: `gorm.Model`

`Device` and `User` are the only two models that previously hand-declared the full
`CreatedAt` / `UpdatedAt` / `DeletedAt` triple with soft delete. Both now embed `gorm.Model`
instead:

```go
// gorm.Model, for reference:
type Model struct {
    ID        uint `gorm:"primaryKey"`
    CreatedAt time.Time
    UpdatedAt time.Time
    DeletedAt gorm.DeletedAt `gorm:"index"`
}
```

Both `Device` and `User` use a **string UUID** as their primary key, so `gorm.Model` cannot
be embedded verbatim — its `ID uint` would collide with the declared `ID string`. The fix,
applied in §5.1 and §6.1: embed `gorm.Model`, then redeclare
`ID string \`gorm:"primarykey;type:text"\`` immediately after it. Go resolves the shallower
(depth-0) field over the embedded (depth-1) one, so the UUID `ID` wins while `gorm.Model`'s
`CreatedAt` / `UpdatedAt` / `DeletedAt` are still promoted normally. Use this exact pattern
for any future model that needs a UUID primary key with soft delete.

**Watch for field-name collisions when embedding `gorm.Model`.** An embedded `gorm.Model`
occupies the field name `Model` (from its type name). Any struct that also needs a field
literally called `Model` — e.g. a device's hardware model name — must name it something
else. This is why `Device` has `ModelName`, not `Model`: the two would otherwise collide at
the same struct depth, which is a compile error, not a silent shadow. Apply the same caution
if a future model needs a field called `Model` for any other reason.

**All other models are unchanged and keep their existing, purpose-specific timestamp
fields** — do not retrofit `gorm.Model` onto them:
- Models with a plain `uint` primary key and no previous timestamp triple (`DeviceMAC`,
  `IPLease`, `DeviceSession`, `DeviceFingerprint`, `PolicyRule`, `FirewallRule`, `DNSDomain`,
  `RecoveryCode`, ...) keep their explicit `ID uint \`gorm:"primaryKey"\`` and their
  domain-specific time fields (`FirstSeen`, `LastSeen`, `ObservedAt`, ...) exactly as
  specified in §5.1–§5.3. They never had a generic `CreatedAt`/`UpdatedAt`/`DeletedAt` triple,
  so there is nothing to replace.
- `Alert` keeps `Timestamp` (the event time, not the row's creation time) plus its explicit
  `Acknowledged`/`AcknowledgedAt` fields.
- `AuditLog` keeps its own monotonic `ID uint` and `Timestamp time.Time` and must **not**
  gain `UpdatedAt`/`DeletedAt` under any circumstance — it is append-only by design (§6.4),
  and giving it mutable-row semantics would undermine the hash chain.
- `Session` keeps `CreatedAt`, `LastActiveAt`, `IdleExpiresAt`, `AbsoluteExpiresAt`,
  `RevokedAt` as explicit fields — these are distinct domain timestamps, not generic
  bookkeeping, and collapsing them into `gorm.Model` would lose that distinction.
- `VLAN` (composite-free but semantically fixed `VID` key) and `OUIVendor` (composite key
  `Prefix` + `PrefixLen`) cannot use `gorm.Model` regardless, since `gorm.Model` assumes a
  single auto-incrementing `uint` primary key.

---

## 6. Identity and access — full IAAA

This section is **fully implemented in this phase**, not stubbed. It is a security product;
its own access control is part of the product, not scaffolding.

The hub must remain fully administrable **with no internet connectivity**. No external
identity provider, no email-based flows, no cloud dependency anywhere in this layer.

### 6.1 Identification

```go
type UserStatus string

const (
    UserActive   UserStatus = "active"
    UserDisabled UserStatus = "disabled"
    UserLocked   UserStatus = "locked"
)

type User struct {
    gorm.Model                                              // CreatedAt, UpdatedAt, DeletedAt (soft delete)
    ID           string     `gorm:"primarykey;type:text"`   // UUID, overrides gorm.Model's uint ID
    Username     string     `gorm:"uniqueIndex;not null"`   // lowercase, 3–32 chars, [a-z0-9._-]
    Email        string     `gorm:"index"`                  // optional, notifications only
    FullName     string
    Role         Role       `gorm:"not null;index"`
    Status       UserStatus `gorm:"not null;default:active;index"`

    PasswordHash      string     `gorm:"not null" json:"-"`
    PasswordAlgo      string     `gorm:"not null" json:"-"` // "argon2id"
    PasswordChangedAt time.Time  `gorm:"not null"`
    MustChangePassword bool      `gorm:"not null;default:false"`

    TOTPSecret     string  `gorm:"type:text" json:"-"` // encrypted at rest, §6.2
    TOTPEnabled    bool    `gorm:"not null;default:false"`
    TOTPConfirmedAt *time.Time

    FailedLoginCount int        `gorm:"not null;default:0"`
    LockedUntil      *time.Time
    LastLoginAt      *time.Time
    LastLoginIP      string

    CreatedBy *string // User.ID of the creator, null for the bootstrap owner
}

type RecoveryCode struct {
    ID       uint      `gorm:"primaryKey"`
    UserID   string    `gorm:"not null;index"`
    CodeHash string    `gorm:"not null" json:"-"` // Argon2id, same params as passwords
    UsedAt   *time.Time
    CreatedAt time.Time
}
```

Usernames are stored lowercase and compared case-insensitively. Never expose whether a
username exists: authentication failures return one generic error regardless of cause.

### 6.2 Authentication

**Password hashing — Argon2id.** Parameters follow the OWASP minimum configuration, which is
deliberately tuned for constrained hardware and works comfortably on a Raspberry Pi:

```go
// memory 19 MiB, iterations 2, parallelism 1, 16-byte salt, 32-byte key
const (
    argonMemory      uint32 = 19 * 1024
    argonIterations  uint32 = 2
    argonParallelism uint8  = 1
    argonSaltLength  uint32 = 16
    argonKeyLength   uint32 = 32
)
```

Store in PHC string format (`$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`) so parameters can
be upgraded later and old hashes rehashed transparently on next successful login.
Always compare with `crypto/subtle.ConstantTimeCompare`.

**Password policy:** minimum 12 characters, maximum 256 (bound the hashing cost), no
composition rules — length beats character classes. Reject the 100 most common passwords
from an embedded list. Enforce policy server-side; the client may preview it via
`GET /auth/password-policy`.

**Sessions — server-side opaque tokens, not JWT.** Immediate revocation matters more than
statelessness for a security appliance, and JWT would require signing-key management inside
the Yocto image.

```go
type Session struct {
    ID           string    `gorm:"primaryKey;type:text"`  // UUID, safe to log
    UserID       string    `gorm:"not null;index"`
    TokenHash    string    `gorm:"uniqueIndex;not null" json:"-"` // SHA-256 of the token
    CSRFTokenHash string   `gorm:"not null" json:"-"`
    IPAddress    string
    UserAgent    string
    CreatedAt    time.Time `gorm:"not null"`
    LastActiveAt time.Time `gorm:"not null;index"`
    IdleExpiresAt time.Time `gorm:"not null;index"`
    AbsoluteExpiresAt time.Time `gorm:"not null;index"`
    RevokedAt    *time.Time
    RevokedReason string   // logout|logout_all|password_change|role_change|admin_revoke|expired|mfa_change
}
```

The implementation also carries `CSRFEpoch uint` on the session (bumped when the CSRF token
rotates without a full session rotation) and two support tables: `TOTPUsage(UserID, Step)` —
the brief store that rejects TOTP replay within the validity window — and
`SetupToken(TokenHash, ExpiresAt, ConsumedAt)`, the hashed one-time bootstrap token.

- Token: 32 bytes from `crypto/rand`, base64url-encoded. **Only its SHA-256 is stored** —
  the same discipline applied to passwords.
- Delivered in an `httpOnly`, `Secure`, `SameSite=Lax` cookie named `sh_session`.
- Idle timeout 30 minutes (sliding), absolute timeout 12 hours (hard). Both configurable.
- The token is **rotated** on every privilege change: password change, role change, MFA
  enrolment. Old session row is marked revoked, never reused.
- Changing a password revokes **all other** sessions of that user.

**CSRF.** Because authentication is cookie-based, every state-changing request
(`POST`/`PUT`/`PATCH`/`DELETE`) must carry an `X-CSRF-Token` header matching the session's
CSRF token. The token is returned by `GET /auth/session` and rotated together with the
session token. `GET`/`HEAD` are exempt.

> Cross-origin note: in development the frontend runs on a separate origin, so the browser
> requires `SameSite=None; Secure` plus an exact CORS origin and `credentials: "include"`.
> The cleaner path is a dev proxy that puts frontend and API on the same origin — then
> `SameSite=Lax` holds in development too. Recommend the proxy in the README.
> `Secure` cookies require HTTPS; `localhost` is exempt in all major browsers.
> In production the PWA is served from the hub, so everything is same-origin anyway.

**Multi-factor — TOTP (RFC 6238).** SHA-1, 6 digits, 30-second period, ±1 step drift window.
Enrolment is two-phase: `POST /auth/mfa/setup` returns the secret and an `otpauth://` URI,
and MFA only becomes active after `POST /auth/mfa/confirm` verifies a live code. Confirmation
also issues 10 single-use recovery codes, shown exactly once.

The TOTP secret is encrypted at rest with AES-256-GCM using a key derived from a
device-local secret. `// TODO(system): derive the key material from hardware-bound storage
(e.g. the CPU serial or a TPM if present) instead of the config file.`

Every accepted TOTP code is stored briefly to reject replay within its validity window.

**Brute-force resistance:**
- Per-account: exponential backoff from the 3rd failure, lock after 10 failures for 15
  minutes, auto-releasing. `FailedLoginCount` resets on success.
- Per-IP: rate limit on `/auth/login` — 10 attempts per minute, 60 per hour.
- Login response time is padded to a constant floor so account existence cannot be timed.
- Lockout is deliberately auto-expiring: a permanent lock would turn the login form into a
  denial-of-service vector against the household's own administrator.

**First-run bootstrap — no default credentials, ever.**
Shipping a default password is the single most exploited weakness in consumer IoT, and this
product exists to argue against it. When the `users` table is empty:

1. Every route except `GET /setup/status` and `POST /setup/bootstrap` returns
   `503` with code `setup_required`.
2. A one-time setup token (32 random bytes) is generated and **printed to stdout and the
   system console**, then stored hashed. Obtaining it requires physical or serial access to
   the hub — proof of presence.
3. `POST /setup/bootstrap` accepts that token plus the owner's username and password, creates
   the single `owner` account, invalidates the token and writes the first audit entry.

**Account recovery** is deliberately offline: recovery codes, or an owner-initiated reset by
another administrator. `// TODO(system): physical recovery path — a GPIO button held during
boot re-arms the setup token.` No email-based reset flow exists; there may be no internet.

### 6.3 Authorization

Role-based, with permissions declared as constants and the role→permission mapping held in
code — versioned with the source, not mutable at runtime. The mapping is exposed read-only
through the API so the UI can hide controls the user cannot use.

```go
type Role string

const (
    RoleOwner    Role = "owner"    // full control, incl. user management and ownership transfer
    RoleAdmin    Role = "admin"    // full network/security control, limited user management
    RoleOperator Role = "operator" // day-to-day operation, no policy or user changes
    RoleViewer   Role = "viewer"   // read-only
)

type Permission string

const (
    PermDeviceRead        Permission = "device:read"
    PermDeviceUpdate      Permission = "device:update"
    PermDeviceClassify    Permission = "device:classify"
    PermDeviceDelete      Permission = "device:delete"
    PermDevicePSKRotate   Permission = "device:psk:rotate"
    PermDevicePSKRevoke   Permission = "device:psk:revoke"
    PermDeviceStaticIP    Permission = "device:static_ip:manage"
    PermInternetWindow    Permission = "device:internet_window:grant"

    PermOnboardingRead    Permission = "onboarding:read"
    PermOnboardingDecide  Permission = "onboarding:decide"

    PermVLANRead          Permission = "vlan:read"
    PermVLANUpdate        Permission = "vlan:update"

    PermPolicyRead        Permission = "policy:read"
    PermPolicyUpdate      Permission = "policy:update"

    PermFirewallRead      Permission = "firewall:read"
    PermFirewallRuleWrite Permission = "firewall:rule:write"
    PermFirewallApply     Permission = "firewall:apply"

    PermAlertRead         Permission = "alert:read"
    PermAlertAck          Permission = "alert:acknowledge"
    PermAlertFalsePos     Permission = "alert:false_positive"

    PermQuarantineRead    Permission = "quarantine:read"
    PermQuarantineRelease Permission = "quarantine:release"

    PermDNSRead           Permission = "dns:read"
    PermDNSTrust          Permission = "dns:trust"
    PermDNSBlock          Permission = "dns:block"

    PermWiFiRead          Permission = "wifi:read"
    PermWiFiUpdate        Permission = "wifi:update"

    PermSystemRead         Permission = "system:read"
    PermSystemReboot       Permission = "system:reboot"
    PermSystemFactoryReset Permission = "system:factory_reset"

    PermUserRead          Permission = "user:read"
    PermUserWrite         Permission = "user:write"
    PermUserDelete        Permission = "user:delete"
    PermSessionReadAll    Permission = "session:read_all"
    PermSessionRevokeAny  Permission = "session:revoke_any"
    PermAuditRead         Permission = "audit:read"
)
```

| Permission group | owner | admin | operator | viewer |
|---|:--:|:--:|:--:|:--:|
| `*:read`, `system:read` | ✅ | ✅ | ✅ | ✅ |
| `device:update`, `device:classify` | ✅ | ✅ | ✅ | — |
| `device:internet_window:grant` | ✅ | ✅ | ✅ | — |
| `alert:acknowledge` | ✅ | ✅ | ✅ | — |
| `quarantine:release` | ✅ | ✅ | ✅ | — |
| `dns:trust`, `dns:block` | ✅ | ✅ | ✅ | — |
| `device:psk:*`, `device:static_ip:manage` | ✅ | ✅ | — | — |
| `onboarding:decide` | ✅ | ✅ | — | — |
| `vlan:update`, `policy:update` | ✅ | ✅ | — | — |
| `firewall:rule:write`, `firewall:apply` | ✅ | ✅ | — | — |
| `wifi:update`, `alert:false_positive` | ✅ | ✅ | — | — |
| `user:read`, `session:read_all`, `audit:read` | ✅ | ✅ | — | — |
| `system:reboot` | ✅ | ✅ | — | — |
| `user:write`, `user:delete`, `session:revoke_any` | ✅ | ⚠️ | — | — |
| `system:factory_reset`, ownership transfer | ✅ | — | — | — |

⚠️ An `admin` may create, modify, disable, enable and delete `operator` and `viewer` accounts,
but never an `owner` or another `admin`. Privilege escalation to one's own or a higher role is
rejected regardless of permission bits — enforce this as an explicit check, not as an emergent
property of the matrix. The permission opens the endpoint; `CanManage` decides who may be on
the other end of it, and both checks are required.

**Availability is separated from destruction.** `system:reboot` sits with `admin` because
restoring service is an on-call action and an appliance that only its owner can restart is an
appliance that stays down. `system:factory_reset` stays with the owner: it destroys every
segment, policy and device identity, and has no undo. Both re-authenticate in the request body
(current password, TOTP when enrolled, and a literal `confirm` value naming the operation), so
a live session alone is never sufficient authority for either.

Enforcement is a single Echo middleware:

```go
e.POST("/api/v1/devices/:id/classify",
    h.ClassifyDevice,
    mw.Authenticated(),
    mw.RequirePermission(auth.PermDeviceClassify),
)
```

Rules for the agent:
- **Every** route except `/healthz`, `/setup/*`, `/auth/login`, `/auth/recovery`,
  `/auth/password-policy` and `/swagger/*` carries `mw.Authenticated()`. There are no
  unauthenticated data routes. (`/auth/recovery` is unauthenticated by necessity — a user who
  cannot sign in cannot hold a session — and `/auth/password-policy` exists so the client can
  preview the policy before authentication; both are rate limited alongside `/auth/login`.)
- Authorization failures return `403` with code `permission_denied` and are **audited**.
  Authentication failures return `401` with code `unauthenticated`.
- Never encode permissions in the client-visible session payload as authority — the client
  copy exists only to render the UI; the server always re-checks.

### 6.4 Accountability

Every security-relevant action produces an audit record. This is the "second A" that most
implementations skip, and for this product it is a feature, not overhead.

```go
type AuditResult string

const (
    AuditSuccess AuditResult = "success"
    AuditFailure AuditResult = "failure"
    AuditDenied  AuditResult = "denied"
)

type AuditLog struct {
    ID           uint        `gorm:"primaryKey"` // monotonic, defines chain order
    Timestamp    time.Time   `gorm:"not null;index:idx_audit_ts,sort:desc"`
    ActorUserID  *string     `gorm:"index"`      // null for system/unauthenticated actions
    ActorUsername string                         // denormalised: survives user deletion
    ActorRole    string
    SessionID    *string
    Action       string      `gorm:"not null;index"` // e.g. "device.classify"
    ResourceType string      `gorm:"index"`          // device|vlan|firewall_rule|user|session
    ResourceID   string      `gorm:"index"`
    Result       AuditResult `gorm:"not null;index"`
    IPAddress    string
    UserAgent    string
    Details      string      `gorm:"type:text"` // JSON: before/after diff, denied permission
    PrevHash     string      `gorm:"not null"`
    Hash         string      `gorm:"not null"`
}
```

**Tamper-evident chaining.** Each record's `Hash` is
`SHA-256(ID || Timestamp || ActorUserID || Action || ResourceType || ResourceID || Result || Details || PrevHash)`,
where `PrevHash` is the previous record's `Hash` (the genesis record uses 64 zero characters).
Deleting or editing any entry breaks the chain and is detectable by
`GET /audit/verify`, which walks the chain and reports the first inconsistent ID.

**Append-only.** No update or delete endpoint exists. The repository exposes only `Append`
and read methods. `// TODO(migrations): add SQLite triggers rejecting UPDATE and DELETE on
audit_logs to enforce this at the storage layer.`

Auditable actions, at minimum:

| Category | Actions |
|---|---|
| Authentication | `auth.login` (success/failure, with reason in `Details`), `auth.logout`, `auth.logout_all`, `auth.session_expired`, `auth.lockout` |
| MFA | `mfa.setup`, `mfa.confirm`, `mfa.disable`, `mfa.recovery_code_used`, `mfa.recovery_codes_regenerated` |
| Credentials | `password.change`, `password.reset_by_admin`, `password.policy_violation` |
| Authorization | `authz.denied` — every 403, with the required permission in `Details` |
| Users | `user.create`, `user.update`, `user.role_change`, `user.disable`, `user.enable`, `user.delete`, `ownership.transfer` |
| Sessions | `session.revoke`, `session.revoke_all` |
| Network | `device.classify`, `device.update`, `device.delete`, `device.psk_rotate`, `device.psk_revoke`, `device.static_ip_set`, `device.internet_window_grant`, `device.internet_window_revoke` |
| Onboarding | `onboarding.approve`, `onboarding.reject` |
| Policy | `vlan.update`, `policy.update`, `firewall.rule_create`, `firewall.rule_update`, `firewall.rule_delete`, `firewall.apply`, `firewall.rollback` |
| Detection | `alert.acknowledge`, `alert.false_positive`, `quarantine.release`, `quarantine.auto` (actor null) |
| DNS / WiFi | `dns.trust`, `dns.block`, `dns.unblock`, `wifi.update` |
| System | `setup.bootstrap`, `system.factory_reset` |

Retention: keep everything for 365 days by default, configurable.
`// TODO(migrations): add a pruning job that preserves chain integrity by recording a
checkpoint hash when truncating the tail.`

**Never log:** passwords, password hashes, session tokens, CSRF tokens, TOTP secrets,
recovery codes, PSK values. Redact these from `Details` diffs by field name, using an
allow-list of loggable fields rather than a deny-list.

### 6.5 Auth API surface

```
GET    /api/v1/setup/status              → { setup_required: bool }
POST   /api/v1/setup/bootstrap           { setup_token, username, password, full_name }

POST   /api/v1/auth/login                { username, password, totp_code? }
                                         → 200 + Set-Cookie, or 401,
                                           or 200 { mfa_required: true } when TOTP is pending
POST   /api/v1/auth/logout
POST   /api/v1/auth/logout-all
GET    /api/v1/auth/session              → current user, role, permissions[], csrf_token
GET    /api/v1/auth/password-policy

POST   /api/v1/auth/password             { current_password, new_password }
POST   /api/v1/auth/mfa/setup            → { secret, otpauth_uri }
POST   /api/v1/auth/mfa/confirm          { totp_code } → { recovery_codes[] }
POST   /api/v1/auth/mfa/disable          { password, totp_code }
POST   /api/v1/auth/mfa/recovery-codes   { password, totp_code } → regenerate
POST   /api/v1/auth/recovery             { username, recovery_code, new_password }

GET    /api/v1/sessions                  own sessions
DELETE /api/v1/sessions/:id              revoke one
GET    /api/v1/users                     [user:read]
POST   /api/v1/users                     [user:write]
GET    /api/v1/users/:id                 [user:read]
PATCH  /api/v1/users/:id                 [user:write]
POST   /api/v1/users/:id/password-reset  [user:write]  → sets MustChangePassword
POST   /api/v1/users/:id/disable         [user:write]
POST   /api/v1/users/:id/enable          [user:write]  → also clears a brute-force lockout
DELETE /api/v1/users/:id                 [user:delete]
GET    /api/v1/users/:id/sessions        [session:read_all]
POST   /api/v1/roles                     — not implemented; roles are static
GET    /api/v1/roles                     role→permission matrix, for UI rendering

GET    /api/v1/audit                     [audit:read] ?actor=&action=&resource_type=
                                                      &result=&from=&to=&limit=&offset=
GET    /api/v1/audit/verify              [audit:read] → { valid: bool, broken_at_id?: uint }
```

---

## 7. System layer — interfaces and the `//TODO` convention

This is the most important structural rule. **Do not scatter `//TODO` across handlers.**
All OS integration hides behind interfaces in `internal/system/`, with mock implementations
in `internal/system/mock/`. Moving to real logic then means writing a second implementation,
touching neither handlers, services, nor the API contract.

```go
package system

// Renders the nftables ruleset from the database and applies it atomically
type FirewallRenderer interface {
    Render(ctx context.Context) (string, error)
    Apply(ctx context.Context) (generation int, err error)
    Rollback(ctx context.Context, generation int) error
}

// hostapd control: wpa_psk_file, dynamic VLAN, PSK rotation
type HostapdManager interface {
    // pskID is the durable identifier stored on Device.PSKID and DevicePSK.PSKID;
    // psk is the secret, handed to the caller exactly once and never persisted.
    GeneratePSK(ctx context.Context, deviceID string) (psk string, pskID string, err error)
    RevokePSK(ctx context.Context, pskID string) error
    AssignVLAN(ctx context.Context, pskID string, vid uint) error
    Reload(ctx context.Context) error
    ConnectedStations(ctx context.Context) ([]Station, error)
}

type DHCPManager interface {
    SetReservation(ctx context.Context, mac, ip string, vid uint) error
    RemoveReservation(ctx context.Context, mac string) error
    ActiveLeases(ctx context.Context) ([]Lease, error)
}

type SuricataReader interface {
    Status(ctx context.Context) (ServiceStatus, error)
    RecentEvents(ctx context.Context, since time.Time, limit int) ([]RawEvent, error)
}

// Timed internet access, granted per device address within a segment.
//
// Originally specified as IpsetManager, on the assumption that ipset would carry the timeout.
// The deployed appliance has no ipset binary and instead declares one timeout set per segment
// inside its nft table, so every method is scoped to a VLAN. The database still holds the rule
// (a FirewallRule with ExpiresAt); the kernel set holds only the countdown, because it expires
// entries reliably across a hung process in a way a Go timer cannot.
type InternetWindowManager interface {
    GrantInternetWindow(ctx context.Context, vid uint, ip string, ttl time.Duration) error
    RevokeInternetWindow(ctx context.Context, vid uint, ip string) error
    ActiveWindows(ctx context.Context) ([]Window, error)
}

type OUIResolver interface {
    Lookup(ctx context.Context, mac string) (vendor string, randomized bool, err error)
}

// Two interfaces beyond the original six exist in the implementation:
//
// SecretProvider supplies device-local key material (AES key for TOTP-at-rest, CSRF signing
// key), derived per purpose. It exists so internal/auth can encrypt and sign without owning
// any OS or hardware concern — which is what keeps TODO(system) out of internal/auth.
type SecretProvider interface {
    DeviceKey(ctx context.Context, purpose string) ([]byte, error)
}

// SystemController performs whole-appliance operations (owner-gated, re-authenticated and
// audited by the caller) and reports host facts for GET /system/status.
type SystemController interface {
    FactoryReset(ctx context.Context) error
    Reboot(ctx context.Context) error
    Info(ctx context.Context) (HostInfo, error)
}
```

### Marker convention

```go
// TODO(system):     OS integration — the only category permitted outside internal/system/mock
// TODO(migrations): schema/migration work deferred to Stage 3
// TODO(hardening):  security improvement identified but out of this phase's scope
```

Every `//TODO` must carry a prefix so categories can be filtered with `grep`.

### Required mock behaviour

- `OUIResolver.Lookup` correctly detects the locally administered bit
  (`first octet & 0x02`) and returns `randomized=true` without attempting a lookup; otherwise
  it performs a longest-prefix match over `oui_vendors` in 36 → 28 → 24 bit order. The table
  is populated from the seed.
- `FirewallRenderer.Render` produces **realistic, syntactically valid** nftables output from
  the rules in the database. This has real value for the UI (ruleset preview) and validates
  the materialisation logic. Only `Apply` is stubbed.
- The rest return plausible synthetic data and `nil`, with `// TODO(system):` in the body.

---

## 8. Domain API surface

Prefix `/api/v1`. UTC timestamps, RFC3339 in JSON. List responses use the envelope
`{ "data": [...], "total": N, "limit": N, "offset": N }`. Required permission in brackets.

### Devices
```
GET    /devices                       [device:read]   ?vlan=&classification=&active=&search=
GET    /devices/:id                   [device:read]
PATCH  /devices/:id                   [device:update] { display_name, notes }
DELETE /devices/:id                   [device:delete] soft delete
POST   /devices/:id/classify          [device:classify] { vlan_id, classification }
GET    /devices/:id/sessions          [device:read]
GET    /devices/:id/leases            [device:read]
GET    /devices/:id/fingerprints      [device:read]
GET    /devices/:id/domains           [dns:read]
GET    /devices/:id/alerts            [alert:read]
POST   /devices/:id/psk/rotate        [device:psk:rotate]
DELETE /devices/:id/psk               [device:psk:revoke]
PUT    /devices/:id/static-ip         [device:static_ip:manage] { ip_address }
DELETE /devices/:id/static-ip         [device:static_ip:manage]
POST   /devices/:id/internet-window   [device:internet_window:grant] { minutes }
DELETE /devices/:id/internet-window   [device:internet_window:grant]
```

### Onboarding
```
GET    /onboarding/pending            [onboarding:read]
POST   /onboarding/:id/approve        [onboarding:decide] { vlan_id, display_name }
POST   /onboarding/:id/reject         [onboarding:decide]
```

### VLANs and policy
```
GET    /vlans                         [vlan:read]
GET    /vlans/:vid                    [vlan:read]
PATCH  /vlans/:vid                    [vlan:update] { display_name, client_isolation,
                                                      policy_profile_id }
GET    /vlans/:vid/devices            [device:read]
GET    /policy-profiles               [policy:read]
GET    /policy-profiles/:id           [policy:read]
GET    /policy-profiles/:id/rules     [policy:read]
```

### Firewall
```
GET    /firewall/rules                [firewall:read] ?scope=&origin=&vlan_id=&device_id=
POST   /firewall/rules                [firewall:rule:write]
PATCH  /firewall/rules/:id            [firewall:rule:write]
DELETE /firewall/rules/:id            [firewall:rule:write]
GET    /firewall/deviations           [firewall:read]  rules diverging from the profile preset
GET    /firewall/preview              [firewall:read]  rendered ruleset (text)
GET    /firewall/status               [firewall:read]  desired vs applied generation, drift and
                                                       the last convergence error
POST   /firewall/apply                [firewall:apply]
POST   /firewall/rollback             [firewall:apply] { generation } — replay a recorded
                                                       FirewallGeneration; the interface always
                                                       had Rollback, the surface now exposes it
```

### Alerts and quarantine
```
GET    /alerts                        [alert:read] ?severity=&device_id=&since=&acknowledged=
GET    /alerts/:id                    [alert:read]
POST   /alerts/:id/acknowledge        [alert:acknowledge]
POST   /alerts/:id/false-positive     [alert:false_positive]
GET    /quarantine                    [quarantine:read]
POST   /quarantine/:device_id/release [quarantine:release] { target_vlan_id }
```

### DNS, WiFi, system
```
GET    /dns/domains                   [dns:read] ?device_id=&is_new=&blocked=
POST   /dns/domains/:id/trust         [dns:trust]
POST   /dns/domains/:id/block         [dns:block]
DELETE /dns/domains/:id/block         [dns:block]
GET    /wifi/settings                 [wifi:read]
PATCH  /wifi/settings                 [wifi:update]
GET    /system/status                 [system:read]
POST   /system/reboot                 [system:reboot]        { password, totp_code?,
                                                               confirm: "reboot" }
POST   /system/factory-reset          [system:factory_reset] { password, totp_code?,
                                                               confirm: "factory-reset" }
GET    /oui/lookup                    [device:read] ?mac=
GET    /healthz                       unauthenticated
```

### Reclassification flow

`POST /devices/:id/classify` must, in a single transaction:

1. update `Device.VLANID`, `Classification`, `ClassifiedBy`, `ClassifiedAt`;
2. close the current `IPLease` (`IsCurrent=false`) and create a new one in the target VLAN;
3. materialise firewall rules from the target VLAN's policy profile;
4. bump `FirewallState.DesiredGeneration`;
5. append an `AuditLog` entry with the before/after VLAN in `Details`.

Then commit, and only then converge the system layer.

**Step 4 is intent, not action** — a revision of the original design, forced by the hardware
this ships to. Calling `HostapdManager.AssignVLAN` and `FirewallRenderer.Apply` inside the
transaction (as first specified) breaks three ways against a real appliance: a later failure
rolls the database back while the kernel keeps the new ruleset, leaving the rendered artifact
ahead of the truth; an `nft` or `hostapd_cli` exec holds the *only* database connection
(`SetMaxOpenConns(1)`) for its whole duration; and a transient exec failure aborts an otherwise
valid device move. So the transaction records intent, and a single reconciler goroutine
converges the firewall and then the access point toward the database, recording
`AppliedGeneration` and any error. Divergence is reported by `GET /firewall/status`; the
handler waits ~2s so the common case still answers with final state. See SYSTEM-INTEGRATION.md
§1 and Step 5.

The same service handles onboarding, user-initiated reclassification and automatic IDS
quarantine — they differ only in `ClassifiedBy` and the audit actor. **Do not duplicate
this logic.**

---

## 9. Seed data

Idempotent, executed at startup when the database is empty.

- **8 VLANs** from §1 (VLAN 99 with `IsDeployed=false`).
- **6 built-in policy profiles**: `quarantine_lockdown`, `iot_strict`, `cam_no_internet`,
  `trusted_open`, `guest_internet_only`, `cloud_native_egress` (VLAN 30 needs a preset like
  every other deployed segment) — each with 3–6 rules.
- **15 devices** mirroring the project lab:
  - VLAN 40: Tapo C200, Eufy Indoor Cam 2K
  - VLAN 50: Tapo P100, Aqara Smart Lock U200 Lite
  - VLAN 30: Xiaomi Robot Vacuum X20+
  - VLAN 10: two phones **with randomised MACs** (locally administered bit set, to exercise
    the fingerprint path), a laptop, a NAS
  - VLAN 20: one guest device
  - VLAN 60: Home Assistant
  - VLAN 5: two devices awaiting onboarding plus one placed there automatically by the IDS
    (`ClassifiedBy=ids_quarantine`)
  - Tenda A301 as an inactive device (`IsActive=false`), for the history view
- **~30 alerts** spread over time, mixed severities, some acknowledged, one marked false
  positive, one with `AutoQuarantined=true` linked to the quarantined device.
- **~40 DNS records**, 3–4 with `IsNew=true`.
- **OUI prefixes** for lab vendors (TP-Link, Xiaomi, Aqara/Lumi, Anker/Eufy, Tenda,
  Raspberry Pi Foundation), including one MA-M and one MA-S entry to exercise
  longest-prefix matching.
- **Sessions and leases**: 2–5 historical sessions per active device.

**No users are seeded.** The first run must go through `/setup/bootstrap`. Provide a separate
`make seed-dev` target that creates **three** demo accounts — `admin`, `operator`, `viewer`
(password `ChangeMe_Dev_2026!`, all with `MustChangePassword=true`) — so the frontend can
exercise the permission matrix; the owner row is exercised through the bootstrapped account.
Deliberately **no demo owner**: an owner created anywhere but `/setup/bootstrap` would be the
hardcoded fallback account this product forbids, and it would make the fresh-database
acceptance criterion unreproducible. The target must be excluded from production builds via a
build tag, must refuse to run when `config.Environment != "development"`, and must refuse to
run while the users table is empty (bootstrap first).

---

## 10. Conventions

- **DTOs are separate from GORM models.** A handler never returns a GORM struct directly.
  The API contract stays stable independently of schema changes. Any struct containing
  credentials carries `json:"-"` as a second line of defence.
- **MAC addresses** are normalised to lowercase hex without separators on write, formatted
  as `aa:bb:cc:dd:ee:ff` only in DTOs.
- **The device representation carries its current address.** `GET /devices` and
  `GET /devices/:id` return `ip_address` (the current lease), `ip_addresses` (all current
  leases, for a device observed under several MACs) and `is_static_ip` (a DHCP reservation on
  the current lease). Only leases with `IsCurrent=true` are preloaded — a reclassified device
  accumulates closed leases, and surfacing one would point the operator at an address that now
  belongs to a different device in a different segment. The full history stays at
  `GET /devices/:id/leases`.
- **GORM substitutes column defaults for zero-valued fields on insert.** A field carrying
  `gorm:"default:true"` that holds `false` at `Create` time is written as `true`, and the
  substituted value is written back into the struct — so the bug is invisible from both the
  code and the returned object. `Select("*")` does not help: it controls which columns are
  included, not what value they carry. Where a `false` must reach a `default:true` column
  (`Device.IsActive`, `VLAN.ClientIsolation`, `IPLease.IsCurrent`), re-assert it with an
  explicit `Update` inside the same transaction — see `internal/seed/flags.go`. Do not change
  the field types to `*bool`; §5 pins them.
- **Errors** use `{ "error": { "code": "device_not_found", "message": "..." } }`.
  Codes are machine-readable snake_case; messages are English and safe to display.
  Authentication errors always use the generic `invalid_credentials` — never reveal whether
  the username exists, whether the password or the TOTP code was wrong, or that the account
  is locked.
- **CORS** allows exact origins from config (`http://localhost:5173`, `http://localhost:3000`)
  with `AllowCredentials: true`. A wildcard origin is invalid with credentials and must
  never be used.
- **Security headers** on every response: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store` on all authenticated responses.
- **Logging** uses the Echo logger plus a request ID. Log the session ID, never the token.

---

## 11. OpenAPI

Every handler annotated for swaggo (`@Summary`, `@Description`, `@Tags`, `@Param`,
`@Success`, `@Failure`, `@Security`). Generate with `swag init -g cmd/api/main.go -o docs`.
Swagger UI at `/swagger/*`.

Tags: `auth`, `setup`, `users`, `sessions`, `audit`, `devices`, `onboarding`, `vlans`,
`policies`, `firewall`, `alerts`, `quarantine`, `dns`, `wifi`, `system`.

Declare the cookie security scheme and mark every protected route with `@Security`.
Document the required permission for each route in its `@Description` — the frontend uses
this to build the permission-aware UI.

---

## 12. Makefile

```
make run        # go run ./cmd/api
make build      # go build -o bin/securityhub-api ./cmd/api
make docs       # swag init
make seed-dev   # development accounts (blocked outside development)
make reset      # delete the database file and re-run the seed
make tidy       # go mod tidy
make lint       # go vet
make arm        # GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build
```

`make arm` succeeding is the proof that no CGO-dependent library has crept in. Run it after
every dependency addition — catching this now is free; catching it during Yocto packaging
is not.

---

## 13. Acceptance criteria

1. `make run` starts the server, creates `securityhub.db`, runs AutoMigrate and the seed.
2. `make arm` succeeds with `CGO_ENABLED=0`.
3. On a fresh database every route returns `503 setup_required` except `/healthz`,
   `/setup/status`, `/setup/bootstrap` and `/swagger/*`; the setup token is printed to stdout.
4. After bootstrap, `POST /auth/login` sets an `httpOnly` cookie and `GET /auth/session`
   returns the user with the resolved permission list.
5. A state-changing request without a valid `X-CSRF-Token` is rejected with `403`.
6. A `viewer` calling `POST /devices/:id/classify` receives `403 permission_denied`, and an
   `authz.denied` entry appears in the audit log with the required permission recorded.
7. TOTP enrolment works end to end: setup → confirm with a live code → login now requires the
   code → a recovery code authenticates once and cannot be reused.
8. Changing a password revokes all other sessions of that user; the affected sessions receive
   `401` on their next request.
9. `GET /audit/verify` returns `valid: true`; manually editing any `audit_logs` row makes it
   return `valid: false` with the correct `broken_at_id`.
10. `POST /devices/:id/classify` changes the VLAN, closes the old lease, creates a new one,
    materialises firewall rules and writes an audit entry — all observable via subsequent GETs.
    Ruleset application is separate and eventually consistent: the response's `firewall_sync`
    reports whether the reconciler converged within the wait window, and `GET /firewall/status`
    is the poll target when it did not.
11. `GET /firewall/preview` returns a syntactically valid nftables ruleset.
12. `GET /oui/lookup?mac=` correctly identifies a randomised MAC and performs longest-prefix
    matching otherwise.
13. `grep -r "TODO(system)" internal/handlers/ internal/service/ internal/auth/` returns
    nothing — OS stubs live only behind `internal/system/`.
14. No password, token, TOTP secret, recovery code or PSK appears anywhere in application
    logs or in the audit `Details` field.

---

## 14. Do not

- Do not invoke real system commands (`nft`, `iptables`, `hostapd_cli`, `ipset`, `systemctl`).
- Do not parse real EVE JSON or read from `/var/log/suricata/`.
- Do not fetch IEEE OUI files over the network — seed data only.
- Do not add a live event simulator, SSE or WebSockets.
- Do not serve static files or the frontend — API only.
- Do not switch the SQLite driver to `gorm.io/driver/sqlite`.
- Do not introduce SSID-per-VLAN in any form in the data model.
- Do not ship default credentials, a hardcoded fallback account, or a "debug" bypass of the
  auth middleware. Not even behind a config flag.
- Do not use JWT for session management in this phase.
- Do not store any credential material in reversible form, except the TOTP secret, which is
  encrypted because the protocol requires the plaintext at verification time.
- Do not add Polish (or any other localised) strings anywhere in the backend. All user-facing
  text is keyed and localised in the frontend.
