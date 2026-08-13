# SYSTEM-INTEGRATION.md — bringing `internal/system` to real VantageOS

> Companion to CLAUDE.md. CLAUDE.md describes the mockup phase (done). This describes the
> next phase: replacing `internal/system/mock` with real implementations on the Raspberry Pi.
>
> **Working agreement:** the agent has no access to the hub and must never acquire any. Every
> step below is written as *agent writes code here* → *you run one named command on the hub* →
> *you paste the output back*. No step assumes the agent can see the device.

---

## 0. What is already correct

The seam is in the right place and does not need redesigning:

- Nine interfaces in [system.go](internal/system/system.go): eight consumed through
  `service.Deps` ([classification.go](internal/service/classification.go)), plus
  `SecretProvider`, which feeds the auth layer's key material directly. (`PreflightReporter`
  joined them in Step 2.)
- One wiring point: the `backend.New` call in [main.go](cmd/api/main.go) (`run()`). Swapping an
  implementation is a one-line change; handlers, services, DTOs and the OpenAPI contract are
  untouched.
- `FirewallRenderer.Render` already emits real, syntactically valid nftables from the database
  ([firewall.go](internal/system/mock/firewall.go)), including the NAT chains since Step 7b.
  **This is the single biggest head start** — the hard part of the firewall work
  (materialisation) is done and only `Apply` is fake.
- `HostapdManager.GeneratePSK` already produces real 256-bit entropy; only the `wpa_psk_file`
  write is missing.
- `database.FromContext` lets a system call join the caller's transaction — which is also the
  source of problem §1 below.

So this phase is *additive*. Nothing above `internal/system/` should change, with one exception:
§1.

---

## 1. Blocking design decision: side effects inside the DB transaction — **RESOLVED in Step 5**

> Kept as written because it is the rationale for the design that replaced it. The problem
> below no longer exists: no system call runs inside a transaction. See Step 5.

`Classify` called `Hostapd.AssignVLAN` and `Firewall.Apply` **inside** `database.Tx`. Against
mocks this was harmless. Against real hardware it breaks in three ways:

1. **Rollback divergence.** `Apply` mutates the kernel ruleset. If any later step in the
   transaction fails, the database rolls back but the kernel keeps the new ruleset. That
   directly violates the locked decision *"the database is the source of truth; nftables is a
   rendered artifact"* — after a rollback the artifact is ahead of the truth.
2. **Connection starvation.** `SetMaxOpenConns(1)`. A real `nft -f` or `hostapd_cli` exec holds
   the *only* database connection for its entire duration. Every other write in the API stalls
   behind it, and one hung subprocess wedges the whole appliance with no error and no timeout.
3. **No retry path.** A transient exec failure aborts an otherwise valid device move.

### Recommended fix — desired-state reconciliation

The transaction writes **intent only** (device row, lease, firewall rules, audit entry, plus a
bumped `desired_generation`) and commits. A single-threaded reconciler then notices
`desired != applied`, renders, applies, and records `applied_generation` plus the result.

This is not a workaround; it is the literal statement of the locked invariant. The database
holds truth, the kernel converges toward it, and divergence becomes an *observable* state
(`GET /firewall/status` reports drift) instead of a silent rollback. Retry comes free.

Cost: `POST /devices/:id/classify` becomes eventually consistent. Mitigate by having the
handler wait up to ~2s on the reconcile result, so the common case still returns final state
synchronously and only a slow apply degrades to a pollable `generation`.

### Alternative — post-commit synchronous apply

Keep the call synchronous, but move it *after* commit and mark drift if it fails. Much smaller
change, keeps current API semantics, but gives up retry and leaves a failure window where the
database is ahead of the kernel.

**Recommendation: reconciliation.** It is more work now and the right shape for a security
appliance that must self-heal after a crash or power cut. Decide before Step 5 — everything up
to Step 4 is unaffected either way.

---

## 2. The target image, as probed 2026-08-05

| Fact | Value | Consequence |
|---|---|---|
| Kernel / arch | 6.12.58-v8-16k, aarch64, Pi 5 | Modern; nf_tables available in-kernel. |
| init | **systemd** (`/sbin/init → lib/systemd/systemd`) | Ambient capabilities usable; `ServiceStatus` via D-Bus or `systemctl show`. Step 9 ships a unit file. |
| Packet filter | ~~iptables only — `nft` binary absent~~ → **`nft` present and executable** (re-probed 2026-08-07) | Step 8 is unblocked. See §3. |
| ipset | ~~present~~ → **absent** (re-probed 2026-08-07) | Step 6 must use nft sets. See §3. |
| hostapd | v2.11, `/usr/sbin/hostapd` | Recent enough for everything we need. Build flags still unconfirmed — §2.1. |
| DHCP | **dnsmasq**, `/usr/bin/dnsmasq` | Reservations via `dhcp-hostsfile` + SIGHUP — §2.2. |
| Suricata | present, `/usr/bin/suricata` | Version/mode/`eve.json` path still unconfirmed. |
| rootfs | `/dev/mmcblk0p2` ext4 **rw**, no separate `/var` | Writable; DB placement unconstrained. SD-card wear is the only concern. |

### 2.1 hostapd build flags — **CONFIRMED GOOD**

`strings /usr/sbin/hostapd` reports `wpa_psk_file`, `dynamic_vlan`, `vlan_tagged_interface`,
`full_dynamic_vlan_init` and the runtime message `Assigned VLAN ID %d from wpa_psk_file to ...`.
The binary is built with dynamic VLAN support, so the per-device-PSK identity anchor works on this
image. **Step 7 is unblocked.**

### 2.1a Preflight, as reported by the appliance — re-run 2026-08-07

`GET /system/status` on the hub with `system.backend: linux` reported `ready: false` and these
facts, several of which contradict the table above as originally written:

| Finding | Consequence |
|---|---|
| `/usr/sbin/ipset` **absent** | Step 6 retargeted to nft sets — §3. |
| `/usr/sbin/nft` **present, executable** | Step 8 ungated — §3. |
| `nf_tables` and `x_tables` both loaded | The legacy placeholder is still masquerading; Step 8 retires it. |
| `cap_net_admin`, `cap_net_raw`, `cap_sys_boot` all held | Running as root today; Step 9's unit file grants these ambiently instead. |
| `/var/lib/misc/dnsmasq.leases`, `/var/log/suricata/eve.json` present | Default `system.paths` are right. |
| `/var/run/hostapd` **missing** | Neither hostapd config declares `ctrl_interface`, so no control socket exists. `hostapd_cli` — and therefore `ConnectedStations` — cannot work until one is added and the service restarted. |
| Suricata **7.0.13**, running and enabled | `SuricataReader.Status` returns real data. |
| dnsmasq lease file parses, 0 leases | Correct: no station has associated yet. |

Host figures also came back real (Pi 5, 8 GB RAM, uptime and load from `/proc`). One number is
worth watching: the database partition reported **138 MB free of 497 MB**. Audit retention of 365
days plus one full rendered ruleset per `FirewallGeneration` will grow into that. Step 9 owns the
retention job; generation pruning needs to join it.

### 2.1b Radios and interfaces, as deployed

```
eth0        192.168.99.254/24   WAN uplink (matches network.wan_interface: eth0)
wlan1       192.168.88.1/24     Alfa card — VantageOS-Setup, the per-device-PSK SSID
wlan0       192.168.20.1/24     VantageOS-Guest, a separate radio for visitors
tailscale0  100.76.232.127/32   MANAGEMENT PATH — §2.4 answered
```

- **`tailscale0` is how the appliance is administered.** Step 8's input chain must accept it
  before anything else, or the first rendered ruleset locks the operator out of the box that
  would fix it. This is exactly the scenario the dead-man switch exists for; the whitelist is the
  cheaper half of the answer.
- **`systemd-networkd` owns the interfaces** (§2.4's other question). `/etc/systemd/network/`
  carries per-VLAN `.network` files for VIDs 5, 10, 30, 40, 50 and 60 — **VID 20 (guest) has no
  file**, consistent with guest living on its own radio rather than a tagged VLAN. The API must
  not fight this owner: it renders firewall state, never interface configuration.
- **Addressing — RESOLVED: the database moved to the appliance's scheme.**

  The seed declared `10.0.<vid>.0/24` while the appliance uses `192.168.<vid>.0/24`. Same
  structure, different prefix; the "VID is the third octet" rule held on both sides. The renderer
  emits `SubnetCIDR` straight from the database, so applying a ruleset built from the old values
  would have filtered segments this box does not have — every rule matching nothing, and the
  forward chain's default drop taking every packet, from a ruleset that reads as correct.

  The database moved rather than the appliance: six bridges, their dnsmasq ranges and six
  `.network` files are already deployed and working, and the seed is demo data.

  | VID | Interface | Subnet (both sides, now) |
  |---|---|---|
  | 5 quarantine | `br-vlan5` | 192.168.5.0/24 |
  | 10 trusted | `br-vlan10` | 192.168.10.0/24 |
  | 20 guest | **`wlan0` — no bridge, no tagged VLAN** | 192.168.20.0/24 |
  | 30 cloud_native | `br-vlan30` | 192.168.30.0/24 |
  | 40 cam | `br-vlan40` | 192.168.40.0/24 |
  | 50 iot | `br-vlan50` | 192.168.50.0/24 |
  | 60 services | `br-vlan60` | 192.168.60.0/24 |
  | 99 management | none — reserved | 192.168.99.0/24 ⚠️ **collides with the WAN** |
  | — | `wlan1` 192.168.88.1/24 (Alfa AP) | not modelled, and does not need to be |

  ⚠️ Segment 99 as addressed is the WAN subnet (`eth0` holds 192.168.99.254/24). It reaches no
  ruleset while `is_deployed = false`, because `@lan_subnets` is built from deployed VLANs only.
  Renumber it or the WAN before it is ever brought up.

  VID 20 is a raw radio, not a bridge and not a tagged VLAN, consistent with the approved
  second-SSID exception. Its `VLAN` row still carries a real `SubnetCIDR` because `@lan_subnets`
  covers every deployed segment however it is realised.

### 2.2a dnsmasq as configured — pools, and where reservations go

`/etc/dnsmasq.conf` binds one `interface=` / `listen-address=` / `dhcp-range=` triple per
segment, hands out **`.10`–`.99`** with a 12h lease, and pushes the hub as both router and DNS
(`dhcp-option 3` and `6`). It also carries `host-record=home-assistant.lan,192.168.60.10`, which
is the address the deployed nft rules reference by literal.

The seed originally declared pools of `.100`–`.200` — **disjoint from what dnsmasq actually
hands out**. The API would have "allocated" addresses dnsmasq would never issue while treating
the real range as free. Corrected: the seed now mirrors `.10`–`.99` per segment, and Home
Assistant is seeded at `192.168.60.10` to match the host-record and the rules that name it.

`conf-dir=/etc/dnsmasq.d/,*.conf` is already set, so Step 7's reservations get their own file
there — the API owning one file exclusively, per §2.2 — rather than editing the main config.
There is no `dhcp-hostsfile` yet; Step 7 adds one.

### 2.2 dnsmasq reservations — SIGHUP, not restart

dnsmasq re-reads `dhcp-hostsfile`, `addn-hosts` and `/etc/ethers` on **SIGHUP**, but *not* its
main config file. So reservations must live in a dedicated `dhcp-hostsfile` directory the API
owns exclusively — then adding one is a file write plus a signal, with no daemon restart and no
disruption to existing leases. If reservations went into the main config, every change would
require a restart and drop every lease on the appliance. This shapes Step 7.

### 2.3 Still needed — Suricata and the filter backend

```bash
suricata --build-info | grep -iE '^Version|NFQ|AF_PACKET'; ls -l /var/log/suricata/ 2>/dev/null; iptables --version; cat /etc/dnsmasq.conf 2>/dev/null | grep -vE '^\s*(#|$)'
```

`iptables --version` is the important one — see §3.

---

## 3. Reversed 2026-08-07: nftables now, ipset never

**The preflight run on the appliance inverted both facts this section was built on.**
`/usr/sbin/ipset` does not exist. `/usr/sbin/nft` does, and is executable. Everything below the
horizontal rule is the superseded reasoning, kept because it explains why the code targets the
interfaces it does.

Consequences:

- **`IpsetManager` drops ipset and uses an nft set with a native timeout.** The interface is
  unchanged — `GrantInternetWindow` / `RevokeInternetWindow` / `ActiveWindows` still describe a
  timed grant — so only the implementation swaps. `linux.InternetWindowSet` becomes a set inside
  the rendered `inet securityhub` table rather than a standalone ipset, and
  `ParseIpsetSave` is replaced by parsing `nft -j list set`. This is the arrangement the original
  §3 recommended and then withdrew for want of a binary; the binary is here.
- **Step 8 is gated on nothing.** It stays last purely for blast radius.
- **Nothing else moves.** The renderer already emits nftables, which is now the only filter
  backend the appliance will use.

Two things to confirm before Step 6 writes anything: that `nft --version` runs (the binary is
only 68 KB), and that the set survives the whole-ruleset replace `Apply` performs — a set
declared in the rendered table is flushed with it, so timed grants must either be re-rendered
from the database each apply or live in a table `Apply` does not touch. **The second is
correct**: grants expire in kernel time, and re-rendering them would reset every countdown on an
unrelated firewall change.

---

### Superseded reasoning (kept for the record)

My earlier suggestion (drop ipset, use native nft set timeouts) is **wrong for this image** and
is withdrawn. There is no `nft` binary, so:

- **`IpsetManager` keeps ipset.** `/usr/sbin/ipset` is present and gives exactly the native
  timeout semantics the design wants. Step 6 targets it directly. If nftables lands later, the
  interface is unchanged and only the implementation swaps — which is the whole point of the seam.
- **Step 8 is gated on `nft` arriving.** `FirewallRenderer.Render` emits nftables syntax, and
  rewriting it as an iptables generator would be throwaway work against a subsystem you are
  already planning to replace.

**Resolved: nftables is available; only the userspace binary is missing.**

Probed `iptables v1.8.11 (legacy)`, but `(legacy)` describes the *userspace binary variant*, not
the kernel. The kernel is fine:

- `nf_tables.ko.xz` present, and `nf_tables` is **already loaded** (refcount 0 — loaded, unused).
- `x_tables` loaded with 9 dependents, including `iptable_nat` and `xt_MASQUERADE` — i.e. the
  placeholder config is actively masquerading today. Confirmed as throwaway.

So `nft` is a **package addition** (`nftables`), not a kernel rebuild, and Step 8 is **no longer
gated on anything external**. It stays last in the ordering purely for blast radius. The
`iptables-restore` fallback is withdrawn — unnecessary.

**The hub commits to nftables exclusively.** x_tables and nf_tables register independently at the
same netfilter hooks, so rules from both are evaluated with no single ordering a person can
reason about. On the one box that *is* the firewall, that is not a state to debug in. Step 8
therefore also owns tearing down the placeholder: flush the legacy ruleset and disable whatever
unit installs it, in the same change that starts applying the rendered one.

### 3.1 The deployed ruleset is the specification — captured 2026-08-07

`vantageos-router.service` installs a complete, hand-written `table ip vantageos`. It is not a
placeholder to be swept away; on several points it is **better than what `Render` currently
emits**, and Step 8 must reproduce its semantics rather than replace them with something
weaker. Four things it does that the renderer does not:

1. **It matches on interfaces, not subnets.** `iifname "br-vlan5" oifname "br-vlan10" drop`
   versus the renderer's `ip saddr 192.168.5.0/24`. Interface matching cannot be defeated by a
   device configuring an address from another segment; subnet matching can. The renderer should
   move to `iifname`/`oifname`, which means `VLAN` needs the interface name — `br-vlan<vid>`,
   except guest, which is `wlan0`.
2. **The timed internet windows already exist**, one set per segment that has the feature:
   `quarantine_window`, `cam_window`, `iot_window`, all `type ipv4_addr; flags timeout`, used as
   `iifname "br-vlan5" oifname "eth0" ip saddr @quarantine_window accept`. **Step 6 populates
   these rather than inventing `sh_inet_win`.** The mechanism the product needs is already
   deployed and idiomatic; only the API-driven grant is missing.
3. **`cloud_allow`** is a destination allow-list for the cloud-native segment, paired with a
   `log prefix "CLOUD-EGRESS-ANOMALY "` rule before the drop. The data model has no equivalent
   for "permitted destination addresses per segment" — `DstIP` is per-rule, not a set.
4. **Suricata runs inline on NFQUEUE 0**, via `queue flags bypass to 0` on IoT traffic in both
   directions plus IoT→services and IoT→internet. `flags bypass` means traffic still flows if
   Suricata dies. **A rendered ruleset that omits these queue rules silently turns the IDS off**
   while every filter chain still reads as correct — the same failure shape as the missing NAT
   chain in Step 7b, and worse, because nothing stops working.

#### What applying the current renderer output would do — do not run it

| Deployed | Rendered today | Result |
|---|---|---|
| `input` policy **accept**, `iifname "tailscale0" accept`, `iifname "eth0" accept`, vlan10 → 22/443 | `input` policy **drop**, no tailscale0, no SSH | **Locks the operator out of the appliance**, over both Tailscale and SSH |
| `forward` policy **accept** with explicit drops | `forward` policy **drop** with explicit accepts | Every flow not enumerated dies; the deployed policy is not yet fully expressed in the database |
| `queue ... to 0` on IoT | absent | IDS goes blind, silently |
| `oifname "eth0" masquerade` | same, plus `@lan_subnets` restriction | Compatible |

Step 8's whitelist is therefore not optional and not generic: **`iifname "tailscale0" accept`
and the vlan10 management ports must be in the input chain before the first apply**, alongside
the dead-man switch.

#### Also observed: the IDS is loaded with no rules

The `eve.json` stats report `"rules_loaded": 0` with `"alert": 0` and zero decoder packets.
Zero packets is expected — no station is associated and the lease file is empty — but zero rules
is not explained by an idle network. Suricata is running, wired into NFQUEUE, and incapable of
detecting anything. That is a product gap rather than an integration one, but the alerts half of
this API has nothing real to report until it is fixed.

### Consequence: the renderer had no NAT chain — **resolved by Step 7b**

At the time of this finding `Render` emitted only the `input`, `forward` and `output` filter
chains. That was correct for the mockup — CLAUDE.md only ever specified filter semantics — but
the hub is the router, and `xt_MASQUERADE` above is what currently gives every VLAN its
internet. **Cutting over to a NAT-less rendered ruleset would have lost every segment its
internet the moment the placeholder was flushed**, with the filter chains looking entirely
correct while it happened.

Hence Step 7b (now DONE, see below): pure text generation from database state, testable off the
appliance, no device risk. `renderNAT` in
[firewall.go](internal/system/mock/firewall.go) is the result.

Design: masquerade is *mechanism*, not policy. The `forward` chain already encodes who is allowed
to reach the internet, so the NAT chain does not need to re-express it — it masquerades everything
leaving the WAN interface and lets the filter chain decide who gets that far:

```
chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "<wan>" masquerade
}
```

Both answered and implemented in Step 7b: the uplink is **eth0**, and **DNS interception is
wanted** — it forces `DNSDomain` observation rather than trusting a device to use our resolver.

### 2.4 Remaining open questions

| # | Question | Needed by |
|---|---|---|
| 1 | Management access path — SSH over which VLAN/interface? | Step 8 (this is what a bad ruleset locks you out of) |
| 2 | Who owns the VLAN interfaces today — `systemd-networkd`, `ifupdown`, custom script? | Step 7 (the API must not fight another config owner) |

---

## 4. Ground rules for every step

- Real implementations go in **`internal/system/linux/`**, one file per interface, each
  `//go:build linux`. macOS development keeps compiling; `make arm` keeps proving no CGO.
- Selection via config: `system.backend: mock | linux`, resolved by a factory in
  `cmd/api/main.go`. On non-Linux the factory always returns mock, regardless of config.
- **`TODO(system)` stays confined to `internal/system/`** — acceptance criterion 13 still holds.
- The API runs **non-root**: `CAP_NET_ADMIN` (+`CAP_NET_RAW` if needed), granted by the unit
  file or `setcap`. Not root, not sudo, ever.
- No `sh -c`. Commands are exec'd with an argv slice, an absolute binary path from an
  allow-list, and a context timeout.
- Every step ships with a **verification command you run on the hub** and a **one-line
  revert** (flip `system.backend` back to `mock`, restart).

---

## 5. The plan

Ordered by dependency first, then blast radius. Everything that only **reads** from the hub is
implemented and proven before anything **writes** to it.

### Step 1 — exec runner + backend selection — **DONE**
- [runner.go](internal/system/runner/runner.go) — allow-listed absolute paths, argv only (no
  shell, ever), per-command timeout, bounded output capture, process-group kill, structured
  logging. Secrets travel via `Stdin`, never argv, because `/proc/<pid>/cmdline` is
  world-readable.
- [scripted.go](internal/system/runner/scripted.go) — fake runner so Steps 3+ are testable off
  the appliance.
- [set.go](internal/system/set.go) + [backend/](internal/system/backend/backend.go) — one
  `system.Set`, one factory, `system.backend: mock|linux` in config. Real code is
  `//go:build linux`; macOS falls back to mock with a loud warning.
- `backend/linux.go` returns the mock set today. Selecting `linux` is therefore a **no-op
  behaviour-wise** — deliberately, so the switch is proven on the hub before it changes
  anything on it.

*Verified locally:* `go test ./...` green; `GOOS=linux GOARCH=arm64 CGO_ENABLED=0` builds and
vets (the `linux` files are invisible to a macOS-only build, so this is the only real check);
acceptance criterion 13 still returns nothing.

*To verify on the hub* — deploy the ARM binary, then:

```bash
SECURITYHUB_SYSTEM_BACKEND=linux ./securityhub-api 2>&1 | head -20
```

Expected: a `linux backend selected` line, and a warning naming `/usr/sbin/nft` as absent
(correct — §3) alongside any other missing path. Everything else behaves exactly as today.
*Revert:* drop the env var, or `system.backend: mock`.

### Step 2 — preflight / capability probe *(read-only)* — **DONE**
Probes binaries (runner allow-list), kernel modules (`/proc/modules`), the configured
integration paths (`system.paths` in config: dnsmasq leases, suricata eve.json, hostapd control
directory) and effective capabilities (`CapEff` from `/proc/self/status`: net_admin, net_raw,
sys_boot), surfaced as the `preflight` block of `GET /system/status`. Turns "why did nothing
happen" into a precise, named answer.

- New `system.PreflightReporter` interface; mock reports a single honest "nothing was probed"
  check; the real reporter lives in [internal/system/linux/](internal/system/linux/preflight.go).
- `nft` and `iptables` are *optional* checks (they gate Step 8 only), as are the capability
  checks; a missing integration path is *required* and clears `ready` — that is the exact
  misconfiguration the probe exists to name.
- Pure parsing and check assembly are untagged and fixture-tested on the dev host
  ([parse.go](internal/system/linux/parse.go),
  [preflight_checks.go](internal/system/linux/preflight_checks.go)); only the `/proc` and
  `stat` access is `//go:build linux`.

*Verified locally:* `go test ./...` green incl. the new parser fixtures; `make arm` +
`GOOS=linux go vet` compile the tagged files; smoke test asserts the mock block.
*To verify on the hub:* deploy the arm64 binary, `SECURITYHUB_SYSTEM_BACKEND=linux`, then
`curl -s localhost:8080/api/v1/system/status | jq .preflight` (after bootstrap/login) and paste
the JSON back. Expected: `ready: true` with `/usr/sbin/nft` failing as optional; any failing
`path:` check means `system.paths` needs the image's real location.

### Step 3 — `SystemController` *(Info read-only; Reboot/FactoryReset pulled forward)* — **DONE**
[control.go](internal/system/linux/control.go): `Info` from `/proc/uptime`, `/proc/loadavg`,
`/proc/meminfo` (preferring `MemAvailable`) and `statfs` on the database path, surfaced as the
new `host` block of `GET /system/status`. A source that fails to read degrades that figure to
zero instead of failing the status.

Pulled forward from Step 9 because they demonstrate real control of the appliance:
- **Reboot** — `sync(2)` then `systemctl reboot` through the runner. Needs `CAP_SYS_BOOT` (or
  root); the preflight's `cap:sys_boot` check names the grant before anyone wonders why the
  call failed. The owner/admin re-auth + `confirm: "reboot"` gate is unchanged.
- **FactoryReset** — unlink the database and its WAL sidecars, `sync`, reboot. The next boot
  AutoMigrates fresh, re-seeds and re-arms the setup token: the factory state by construction.

*Verified locally:* parser fixtures green; `make arm` compiles the tagged file.
*To verify on the hub:* `curl -s localhost:8080/api/v1/system/status | jq .host` — uptime,
load, memory and disk should match `uptime` / `free -b` / `df`. Then, with a session:
`POST /api/v1/system/reboot` with `{"password": "...", "confirm": "reboot"}` reboots the box;
factory reset the same way (confirm `factory-reset`) boots it back into `503 setup_required`
with a fresh setup token on the console.

### Step 4 — the remaining read-only implementations — **DONE**
One batch, sharing the runner; nothing writes to the hub. Each linux type wraps the mock as
fallback for its still-mocked write methods, so later steps swap one method at a time:
- `HostapdManager.ConnectedStations` — `hostapd_cli -p <control_dir> all_sta`, parsed by
  [hostapd_parse.go](internal/system/linux/hostapd_parse.go) (keyid → PSKID, vlan_id, flags,
  AKM suite → wpa2-psk/wpa3-sae).
- `DHCPManager.ActiveLeases` — dnsmasq lease-file parse
  ([dhcp_parse.go](internal/system/linux/dhcp_parse.go)); VLAN resolved from the lease IP
  against the deployed VLANs' subnets; a missing lease file is an empty result, not an error.
- `SuricataReader.Status` + `RecentEvents` — `systemctl show` + `suricata --build-info`;
  bounded 512 KiB tail of `eve.json` with a shallow two-field header decode (timestamp,
  event_type) — the full raw line stays in `Payload`, deep EVE parsing remains out of scope.
- `IpsetManager.ActiveWindows` — `ipset save sh_inet_win` parse; "does not exist" is an empty
  result (Step 6's first grant creates the set; both sides share the
  `linux.InternetWindowSet` constant).
- OUI ingest — `cmd/ouiimport`, a local-file IEEE CSV importer (MA-L/MA-M/MA-S with length
  validation, batched upserts). It never fetches; the operator downloads the CSVs. The
  DB-backed resolver in [mock/oui.go](internal/system/mock/oui.go) was already real and stays
  the shared implementation.

Every dashboard number in the PWA is now real on the linux backend, and nothing on the hub has
been written to yet.

*Verified locally:* fixture tests for every parser; `make arm` + `GOOS=linux go vet` compile
the tagged files.
*To verify on the hub:* `curl -s localhost:8080/api/v1/system/status | jq .services` —
`connected_stations` and `active_leases` should match `hostapd_cli all_sta` and the lease
file; suricata block should show the real version. Then
`go run ./cmd/ouiimport -db securityhub.db oui.csv` with a downloaded registry file and spot-check
`GET /oui/lookup?mac=`.

### Step 5 — apply-model refactor *(local, zero device risk)* — **DONE**
The §1 decision, implemented. No system call runs inside a database transaction any more.

- **Intent and convergence are separate.** `Classify`, `POST /firewall/apply`, `PATCH /vlans/:vid`
  (on a profile change) and `POST /devices/:id/psk/rotate` write their rows and bump
  `FirewallState.DesiredGeneration` inside the transaction, then commit. A single reconciler
  goroutine ([reconciler.go](internal/service/reconciler.go)) notices `desired != applied`,
  renders, applies, converges hostapd, and records the generation.
- **`FirewallRenderer.Apply(ctx, generation, ruleset)`** — the generation is now allocated by the
  domain and the rendered text is passed in, so the Step 8 implementation is a bare `nft -f -`
  exec that touches no database handle. That is the direct fix for §1's connection-starvation
  problem.
- **Hostapd converges in the same pass**, after the firewall (a device must never be steered
  into a segment whose ruleset is not installed). The whole PSK→VLAN mapping is declared every
  pass — idempotent, and exactly the shape of the Step 7 `wpa_psk_file` rewrite.
- **Drift is observable**: `GET /firewall/status` reports desired vs applied, the rollback hold,
  and the last error. Classify and apply responses carry a `firewall_sync` block
  (`applied|pending|failed`); the handler waits `system.reconcile_wait_ms` (2s) so the common
  case still answers with final state.
- **Retry and self-healing come free**: failures back off and retry, a 30s tick catches anything
  missed, and a crash mid-apply simply leaves `desired > applied` for the next boot to converge.
- **Rollback is a deliberate, held divergence** rather than a secret fork: `RollbackHold` stops
  the next tick from re-applying head, and any new intent clears it.
- **Audit**: intent entries are unchanged and still inside the transaction. The reconciler adds
  system-actor `firewall.apply_result` entries — one failure per failing target generation
  (never per retry, which would flood the hash chain) and a success only as a recovery marker.

*Verified locally:* `go test ./...` and `go test -race` green, including new tests for
converge-on-kick, a failed transaction touching no kernel state, transient-failure retry, burst
coalescing, `AwaitApplied` timing out on a reconciler that was never started, the rollback hold,
and clean shutdown. Live check: classify returned `firewall_sync.status: "applied"` and
`GET /firewall/status` reported `in_sync: true`.
*To verify on the hub:* `curl -s localhost:8080/api/v1/firewall/status | jq` after a classify —
`in_sync: true` with matching generations. Stopping hostapd and classifying again should return
`firewall_sync.status: "failed"`, show drift in the same endpoint, and converge by itself once
hostapd is back.

### Step 6 — timed internet windows *(smallest blast radius)* — **DONE**
The first writer to the appliance. It adds and removes elements in the per-segment timeout sets
the deployed ruleset already declares (§3.1) and never rewrites the ruleset, so a grant cannot
disturb the firewall and the kernel owns every countdown.

- **`IpsetManager` is now `InternetWindowManager`**, and every method carries a VLAN: the
  appliance declares `quarantine_window`, `cam_window` and `iot_window`, not one global set. The
  set name is derived as `<vlan.Name>_window`, so a renamed or added segment needs no code
  change. A segment with no set has no window feature, reported as `ErrNoWindowSet` rather than
  invented — a set no rule matches on would let a window appear to work while changing nothing.
- **The database still holds every rule.** A grant is a `FirewallRule` with `Origin=user`,
  `DstZone=internet` and `ExpiresAt`; the set holds only the countdown. The service no longer
  calls the system layer at all — it writes the rule, bumps the generation and commits, and the
  reconciler makes the sets match `repository.ActiveInternetWindows`.
- **Windows are re-asserted with their *remaining* lifetime**, which is what makes a reboot
  free: kernel sets do not survive a restart, the rules do, and the first pass after boot
  restores each grant with the time it has left rather than the duration it was given.
- The VLAN comes from the device's **current lease**, not the rule, so a reclassified device's
  stale window converges away instead of lingering in a segment it has left.

**A bug this uncovered:** `reconcileOnce` returned early whenever `desired == applied`, so the
reconciler could only ever repair drift it had caused itself. Window state has a life of its own
— entries expire on the kernel's clock, and a reboot clears them — so windows now converge on
every pass, including passes with no new intent. Ruleset and hostapd convergence stay
generation-gated; only the cheap, idempotent half runs unconditionally.

*Verified locally:* a test grants a window, wipes the kernel's view as a reboot would, and
asserts the reconciler restores it with the remaining time and neither drops nor extends it;
revoking disables the rule and the set element follows. `go test -race` clean.
*To verify on the hub:* grant a window through the API for a device in quarantine, cam or iot,
then `nft list set ip vantageos iot_window` — the address appears with a counting-down timeout.
Revoke it and the element disappears. Reboot with a window live and it comes back with less
time, not more. Revert: `system.backend: mock`.

### Step 7 — DHCP reservations, then hostapd writes — **DONE**

**7a — dnsmasq reservations.** `SetReservation`/`RemoveReservation` became `SyncReservations`,
declaring the whole set: the hostsfile is a rendered artifact like everything else here, so it
self-heals against a reflash or a hand edit. The write is atomic (temp file, fsync, rename) —
dnsmasq may read at any moment, and a partial write silently drops every reservation below the
truncation point. An unchanged set is neither written nor signalled.

**7b — hostapd `wpa_psk_file`.** `RevokePSK`/`AssignVLAN`/`Reload` became `SyncAssignments`.
Revocation is the absence of an entry rather than an edit, so the file cannot accumulate
credentials for devices that no longer exist.

The passphrase constraint shapes this. The database holds identifiers and segments but *never*
secrets, so **the file is the only place a device's passphrase exists** — convergence reads them
back rather than re-deriving them, because a re-render from the database alone would silently
lock every device off the network. `GeneratePSK` therefore writes nothing: it mints, hands the
secret to the caller once, and holds it in memory until the next `SyncAssignments` places it,
which keeps the file write and the daemon reload out of the caller's transaction. A crash in
between loses the secret and the device needs another rotation — the fail-safe direction.

Rendering rejects rather than escapes: a newline in a passphrase would inject an entry granting
a segment nobody assigned, and a space in a keyid would make hostapd read the remainder as the
MAC. The file is written `0600`.

**One operator step precedes each half**, because both daemons re-read data files on demand but
config only on restart:
- `dhcp-hostsfile=` in the dnsmasq config, once — matching `system.paths.dnsmasq_reservations`
  (`/var/lib/securityhub/rendered/reservations` in `deploy/config.production.yaml`).
- `wpa_psk_file=` in the wlan1 hostapd config, once — matching `system.paths.hostapd_psk_file`
  (`/var/lib/securityhub/rendered/wpa-psk` in `deploy/config.production.yaml`).

*To verify on the hub:* set a static IP through the API, then `cat` the reservations file and
confirm dnsmasq honoured it without dropping leases. Rotate a device's PSK and confirm the entry
appears in the psk file with the right `vlanid`, then that the device associates into that
segment. **Do the hostapd half on a lab SSID with a wired path available** — a bad write locks
every device off the WiFi.

### Step 7b — NAT in the renderer — **DONE**
`Render` now emits both nat chains, driven by a new `network` config section
(`wan_interface: eth0`, `dns_interception: true`):

```
chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    ip saddr @lan_subnets udp dport 53 redirect to :53 comment "dns interception"
    ip saddr @lan_subnets tcp dport 53 redirect to :53 comment "dns interception"
}

chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr @lan_subnets oifname "eth0" masquerade comment "wan egress"
}
```

- Masquerade is **mechanism, not policy** — the forward chain already decides who may reach the
  internet, so the nat chain does not restate it. A test asserts the postrouting chain never
  filters, because two places expressing the same policy is how they drift.
- An unset `wan_interface` renders **no** masquerade and logs a warning, rather than guessing an
  interface. A guess would produce a ruleset that looks complete and blackholes every segment.
- Interface names are validated (`[A-Za-z0-9._-]{1,15}`, IFNAMSIZ) before being interpolated into
  the ruleset, so a config value cannot terminate the nft string it sits in.
- The `input` chain already accepts `@lan_subnets` port 53, so redirected queries land correctly.

**Two honest limits of DNS interception**, neither introduced here:
1. It catches **plain DNS only**. DoH (443) and DoT (853) never touch port 53. Denying them is a
   forward-chain policy question — blocking 853 and known DoH endpoints — not something NAT can do.
2. `ip saddr` matches **IPv4 only** in the inet family, consistent with `lan_subnets` and the rest
   of the table. The whole ruleset is v4-only today; on a v6-enabled uplink that is a bypass of
   every chain, not just NAT. Worth its own step before production.

### Step 8 — `Apply` / `Rollback` *(highest blast radius, deliberately last)* — **DONE**

**8a — the renderer matches the deployed semantics** (§3.1). Three corrections, each of which
would otherwise have failed silently:
- **Management is admitted first.** The appliance is administered over `tailscale0` and the old
  input chain had no rule for it, so the first apply would have removed the network and the
  means of repairing it in the same instant. A test asserts the rule exists *and* that nothing
  drops above it.
- **Segments match by interface, not subnet.** `VLAN.InterfaceName` (`br-vlan<vid>`, or `wlan0`
  for guest). A device can configure another segment's address; it cannot arrive on another
  interface.
- **Inspected segments are queued to the IDS**, before the conntrack shortcut, with
  `flags bypass`. `VLAN.IDSInspected` drives it.

**8b — the applier.** `nft -c -f -` validates the whole transaction without touching the kernel,
then `nft -f -` installs it, both over stdin (a ruleset exceeds any argv limit, and
`/proc/<pid>/cmdline` is world-readable). Catching a malformed render at validation makes it a
failed generation the reconciler retries, rather than something the dead-man switch discovers a
minute later — after the appliance has already spent that minute under it.

The transaction is the atomic replace idiom — `table` (create if absent), `delete table`, then
the rendered body — so there is no instant with half a ruleset live. Deleting rather than
flushing matters: a flush leaves behind chains and sets the new ruleset no longer declares, and
those go on matching traffic nobody can account for by reading the configuration.

**The dead-man switch.** `Apply` arms a timer; `Confirm` — called by the reconciler only after
it has durably recorded the generation, which it can only do if the appliance is still reachable
— cancels it. An operator who locks themselves out stops confirming by construction. A stale
confirm for an older generation is ignored. A rollback disarms rather than re-arms, since it is
exactly the deliberate act the switch guards against.

**The table conflict is resolved by ownership.** The API owns `inet securityhub` outright: the
renderer defines it, the applier replaces it, and the per-segment window sets live inside it,
because nft sets must share a table with the rules that reference them. `ip vantageos` is
retired in the *same* nft transaction as the first apply (`system.retire_nft_table`), so the two
never coexist at the same hooks.

**Windows survive an apply.** Replacing a table empties every set in it, so the reconciler
refills the timed-access sets immediately after applying rather than waiting for the next tick —
otherwise an unrelated firewall change would drop every live grant. A test pins this.

*Verified locally:* eleven applier tests (stdin transport, record-before-apply, atomic replace
ordering, validate-before-install, legacy retirement, unconfirmed restore, confirmed no-restore,
stale confirm ignored, rollback replay, rollback disarm, unknown generation) plus the
window-survives-apply test. `go test -race` clean.

#### Cutover on the hub — the one procedure left, and it needs a person there

Nothing below is reversible from a keyboard once the ruleset is live, so do it with a serial
console or physical access available.

1. **Prerequisites, one time each** (both daemons re-read data files on demand but config only
   on restart):
   ```
   dhcp-hostsfile=/var/lib/securityhub/rendered/reservations   → dnsmasq config, then restart it
   wpa_psk_file=/var/lib/securityhub/rendered/wpa-psk           → the wlan1 hostapd config, then restart it
   ```
2. **Dry-run the ruleset before anything installs it.** With `system.backend: linux` and
   `firewall_confirm_seconds` still at its default, fetch the render and check it *without*
   applying:
   ```bash
   curl -s -b jar localhost:8080/api/v1/firewall/preview > /tmp/gen.nft
   nft -c -f /tmp/gen.nft && echo "syntax OK"
   grep -n 'tailscale0' /tmp/gen.nft   # must appear, and must be the first accept in input
   ```
   If `tailscale0` is not there, stop: `network.management_interfaces` is wrong and applying
   would strand you.
3. **Disable the placeholder unit in the same maintenance window.** The applier deletes
   `ip vantageos` on every apply, but `vantageos-router.service` reinstates it on the next boot:
   ```bash
   systemctl disable vantageos-router.service
   ```
   Leave it *running* for now — the delete happens inside the apply transaction, and stopping it
   first would flush the network before the replacement is installed.
4. **Apply**, then watch. `POST /api/v1/firewall/apply` returns `sync.status`. If you lose the
   connection, do nothing: the switch restores the previous ruleset within
   `firewall_confirm_seconds` and the appliance comes back.
5. **Verify**, then reboot once to prove the ruleset survives a cold start with the unit
   disabled:
   ```bash
   nft list ruleset | head -n 40
   nft list set inet securityhub iot_window
   ```

*Revert at any point:* `system.backend: mock`, restart, `systemctl enable --now
vantageos-router.service`.

### Step 9 — packaging and hardening — **PARTIAL**

[vantageos-api.service](deploy/vantageos-api.service) ships with ambient `CAP_NET_ADMIN` and
`CAP_SYS_BOOT`, `NoNewPrivileges`, `ProtectSystem=strict`, a restart policy, journald logging and
`Conflicts=vantageos-router.service`. `WorkingDirectory=/etc/securityhub` is load-bearing: the
config is read relative to the working directory, and a service started from elsewhere falls back
to defaults — which on this appliance meant no legacy-table retirement and no LAN management rule.

`database.path` must be **absolute** and inside `/var/lib/securityhub`. A relative path resolves
under the read-only `WorkingDirectory` and SQLite reports that as `out of memory (14)`, which
sends people looking at RAM; `database.Open` now says what it actually means.

Remaining:
- Re-enable `User=`/`Group=securityhub` — commented out during the cutover to remove a variable,
  and never put back.
- The Yocto recipe (`go.bb`, vendored modules, `CGO_ENABLED=0`).
- The audit-log retention job, which should prune `firewall_generations` alongside: the database
  partition had 138 MB free of 497 MB, and every generation stores a full rendered ruleset.

### Still never tested: a device

No station has associated since the cutover. The forward chain is `policy drop` where the
appliance's previous ruleset was `policy accept`, so **the first real client is the first genuine
test** of whether the seeded profiles enumerate everything a device needs. Three things the
retired ruleset did that the renderer has no equivalent for: the `cloud_allow` destination
allow-list with its `CLOUD-EGRESS-ANOMALY` log rule, the `admin_ip` knob narrowing panel/SSH to
one host, and the guest bandwidth cap (which needs `tc`, absent from the image).

---

## 6. Suggested order of work

**Steps 1–5 are done.** Everything that could be built and proven without touching the hub has
been: the exec runner and backend seam, the preflight probe, `SystemController`, every read-only
integration, and the apply-model refactor. §1 is settled and implemented.

Everything remaining **writes to the appliance**, so each step now needs a hub round-trip. Before
Step 6:

1. Deploy the arm64 binary and run it with `SECURITYHUB_SYSTEM_BACKEND=linux`, then paste back
   `curl -s localhost:8080/api/v1/system/status | jq '.preflight, .host, .services'`. That
   confirms the allow-list, the capability grants and the `system.paths` defaults in one go, and
   answers most of §2.1/§2.3.
2. Run the §2.3 probe command for the Suricata and dnsmasq specifics.
3. Answer §2.4: the management access path (Step 8 is what a bad ruleset locks you out of) and
   who owns the VLAN interfaces today (Step 7 must not fight another config owner).

Two units already exist for work still ahead: `vantageos-api.service` (where this binary
belongs, Step 9) and `vantageos-resetd.service` (a reset daemon that `SystemController.
FactoryReset` should probably call instead of unlinking the database itself). `nginx` and
`vantageos-certgen.service` front the appliance with TLS.

**Steps 1–8 are implemented and tested. Nothing is pointed at the hub yet.**

**Next action:** connect one device to `VantageOS-Setup` and walk it through quarantine →
approve → internet window → lapse. That exercises hostapd, dnsmasq, the renderer and the window
sets against real traffic for the first time.

After that, Step 9 (packaging) is what remains, and it is the only step with no device risk
left in it.
