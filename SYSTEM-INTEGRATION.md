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

- Ten interfaces in [system.go](internal/system/system.go): nine consumed through
  `service.Deps` ([classification.go](internal/service/classification.go)), plus
  `SecretProvider`, which feeds the auth layer's key material directly. (`PreflightReporter`
  joined them in Step 2, `VulnerabilityCatalog` in Step 13.)
- One wiring point: the `backend.New` call in [main.go](cmd/api/main.go) (`run()`). Swapping an
  implementation is a one-line change; handlers, services, DTOs and the OpenAPI contract are
  untouched.
- `FirewallRenderer.Render` already emits real, syntactically valid nftables from the database
  ([firewall.go](internal/system/mock/firewall.go)), including the NAT chains since Step 7b.
  **This is the single biggest head start** — the hard part of the firewall work
  (materialisation) is done and only `Apply` is fake.
- `HostapdManager.RegisterPSK` already places a real credential; only the `wpa_psk_file`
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

### 2.1c Systemd units, as deployed — observed 2026-08-14

The image now bakes in what `deploy/` used to install by hand, and the API's own unit was renamed
in the process. **Nothing in Go names any of these**: the only unit names the binary knows are
`dnsmasq.service` (`kill -s HUP`, `internal/system/linux/dhcp_write.go`) and `suricata`
(`systemctl show`), and both are unchanged. So this rename is a deploy, Makefile and documentation
concern only — no code path had to move.

| Unit | State | Owns |
|---|---|---|
| `security-hub-api.service` | running | this binary — **renamed from `vantageos-api.service`** |
| `security-hub-cert.service` | oneshot, exited | the nginx TLS certificate (`deploy/nginx/generate-cert.sh`) |
| `security-hub-keygen.service` | oneshot, exited | the device key, written once — the API `Requires=` it |
| `vantageos-hostapd.service` | running | **both** BSSes, from two configs in one process (§"Step 7") |
| `vantageos-router.service` | oneshot, exited | the legacy hand-written `table ip vantageos` (§3, §"Step 9") |

`deploy/` ships `security-hub-api.service` and `security-hub-keygen.service`; the recipe patches
them at build time. **`security-hub-cert.service` exists only in the image** — `deploy/` carries the
script it runs but not the unit, so `make check-unit-agrees` cannot see it. Adding a second
definition here would create two units with one name and no way to tell which one the appliance
actually ran; if it needs to live in this repo, take it from the image rather than writing a fresh
one.

### 2.1b Radios and interfaces, as deployed

```
eth0        192.168.99.254/24   WAN uplink (matches network.wan_interface: eth0)
wlan1       192.168.88.1/24     Alfa card — VantageOS, the per-device-PSK SSID + all VLANs
wlan0       192.168.20.1/24     VantageOS-Guest (VID 20), a separate radio for visitors
tailscale0  100.76.232.127/32   MANAGEMENT PATH — §2.4 answered (NOT STABLE: observed as
                                100.79.51.38 on 2026-08-10; it changes when the node is
                                re-registered, so never hardcode it — the ruleset matches
                                on `iifname "tailscale0"` and the cert reads it off the host)
```

- **The two-radio split is a hardware constraint, not a layout choice.** The Alfa card on `wlan1`
  cannot run two SSIDs on one antenna, and it is the radio doing the `dynamic_vlan=2` steering for
  every segment. Guest therefore has to sit on the other radio, which is `wlan0` — hence VID 20
  being a raw radio with no bridge and no `.network` file, while VIDs 5, 10, 30, 40, 50 and 60 are
  bridges behind `wlan1`. Nothing here should be "cleaned up" into a uniform scheme: `wlan1` loses
  its VLAN steering if it has to carry a second SSID.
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
detecting anything. **The ruleset is image configuration, so this is a Yocto-recipe item, not an
API one** — but the alerts half of this API has nothing real to report until the image ships rules.
Step 11 turned the observation into a standing check (`suricata:rules`) rather than a note here,
because a fact this consequential should not live only in a document.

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

### 2.4 Open questions — **both answered, kept for the trail**

| # | Question | Answer |
|---|---|---|
| 1 | Management access path — SSH over which VLAN/interface? | **`tailscale0`** (§2.1b). The address is not stable across re-registration, so the ruleset matches on `iifname "tailscale0"` and never on a literal address. |
| 2 | Who owns the VLAN interfaces today — `systemd-networkd`, `ifupdown`, custom script? | **`systemd-networkd`**, from `/etc/systemd/network/` (§2.1b). The API renders nftables, `wpa_psk_file` and dnsmasq reservations, and writes no interface configuration — so there is nothing to fight over. |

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
- **Reboot** — `sync(2)` then `systemctl reboot` through the runner. The owner/admin re-auth +
  `confirm: "reboot"` gate is unchanged.

  ⚠️ **Corrected 2026-08-10: `systemctl reboot` cannot work on this image, and `CAP_SYS_BOOT`
  was never what authorised it.** That call is D-Bus to logind, which authorises through polkit;
  the capability applies only to a direct `reboot(2)`. The appliance returned
  `Call to Reboot failed: Access denied` with `CAP_SYS_BOOT` held, and **VantageOS ships no polkit
  and will not** — so systemd denies every non-root caller by construction.

  `Reboot` therefore tries systemd and falls back to `syscall.Reboot(LINUX_REBOOT_CMD_RESTART)`,
  which the granted capability does authorise. The fallback is the path that actually runs;
  systemd is tried first only because it is the one that stops services and unmounts filesystems.
  `sync(2)` runs before both, since the syscall does neither.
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
lock every device off the network. `RegisterPSK` therefore writes nothing: it takes the key the
service produced and holds it in memory until the next `SyncAssignments` places it,
which keeps the file write and the daemon reload out of the caller's transaction. A crash in
between loses the secret and the device needs another rotation — the fail-safe direction.

Rendering rejects rather than escapes: a newline in a passphrase would inject an entry granting
a segment nobody assigned, and a space in a keyid would make hostapd read the remainder as the
MAC. The file is written `0600`.

**One operator step precedes each half**, because both daemons re-read data files on demand but
config only on restart:
- `dhcp-hostsfile=/var/lib/securityhub/rendered/reservations` in the dnsmasq config, once.
- `wpa_psk_file=/var/lib/securityhub/rendered/wpa-psk` in `/etc/hostapd/vantageos-hostapd.conf`,
  once, **followed by a restart of `vantageos-hostapd.service`** — `make install-hostapd` does
  both. Resolved on the appliance 2026-08-11 by exactly that.

  The restart is the load-bearing half. hostapd reads its config only at startup, so editing the
  path changes nothing until the process is replaced — and everything downstream (`hostapd_cli`,
  the station table, enrolled devices associating) keeps failing in ways that look like separate
  faults.

  Three things about this appliance that cost an evening to establish, all verified from `/proc`:

  - **The unit is `vantageos-hostapd.service`**, and one process serves both configs:
    `hostapd /etc/hostapd/vantageos-hostapd.conf /etc/hostapd/vantageos-hostapd-guest.conf`.
    Restarting it drops `VantageOS-Guest` as well as `VantageOS`.
  - **`hostapd.service` is a decoy.** It is the stock unit on `/etc/hostapd.conf` with
    `ssid=test`, disabled, and it fails on start with "Could not set channel" because wlan0 is
    already held by the guest AP. Restarting it looks like a broken radio and changes nothing.
  - **`getent` does not exist** on this image; read `/etc/group` directly.

  The file is named in full because the appliance carries three hostapd configs: this one,
  `vantageos-hostapd-guest.conf` on wlan0, and a stock `/etc/hostapd.conf` with `ssid=test` that
  serves nothing. The stock one is disabled and fails on start with "Could not set channel" —
  wlan0 is already held by the guest AP — which reads like a broken radio while both real APs
  are up.

  Both live under `rendered/` because that is the directory the API owns and tmpfiles creates for
  it. Declaring either one directly under `/var/lib/securityhub` points the daemon at a file
  nothing writes, and the failure is silent on the daemon's side — see the `wpa_psk_file`
  mismatch recorded in §"What went wrong".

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
   dhcp-hostsfile=/var/lib/securityhub/rendered/reservations  → dnsmasq config, then restart it
   wpa_psk_file=/var/lib/securityhub/rendered/wpa-psk         → the wlan1 hostapd config, then restart it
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

### Step 9 — packaging and hardening — **DONE 2026-08-15**

[security-hub-api.service](deploy/security-hub-api.service) ships with ambient `CAP_NET_ADMIN` and
`CAP_SYS_BOOT`, `NoNewPrivileges`, `ProtectSystem=strict`, a restart policy, journald logging and
`Conflicts=vantageos-router.service`. `WorkingDirectory=/etc/securityhub` is load-bearing: the
config is read relative to the working directory, and a service started from elsewhere falls back
to defaults — which on this appliance meant no legacy-table retirement and no LAN management rule.

`database.path` must be **absolute** and inside `/var/lib/securityhub`. A relative path resolves
under the read-only `WorkingDirectory` and SQLite reports that as `out of memory (14)`, which
sends people looking at RAM; `database.Open` now says what it actually means.

**`User=`/`Group=securityhub` is back on**, and dropping root turned out to need four things that
capabilities do not cover. Each fails a different subsystem, none of them at startup, so the unit
looks healthy and then a feature quietly stops working:

| Prerequisite | Ships as | What breaks without it |
|---|---|---|
| ~~polkit rule for `systemctl kill dnsmasq` and `reboot`~~ — **withdrawn 2026-08-10** | nothing; `deploy/securityhub-polkit.rules` is deleted | VantageOS ships no polkit and will not, so a rule file had nothing to load it. Reboot now uses the syscall (Step 3). **DHCP reservations are still unresolved — see below.** |
| ownership of the two files the API renders | [securityhub-tmpfiles.conf](deploy/securityhub-tmpfiles.conf) → `/etc/tmpfiles.d/securityhub.conf` | `wpa_psk_file` and the reservations file cannot be written — `ReadWritePaths` lifts systemd's mount, not POSIX permissions |
| `ctrl_interface_group=securityhub` in the wlan1 hostapd config | by hand, alongside `ctrl_interface=` | the control socket is root:root 0770, so `hostapd_cli` cannot open it |
| `securityhub` in the group owning `/var/lib/misc/dnsmasq.leases` | by hand | `ActiveLeases` reads nothing, so the observer records no addresses |

`make install-arm` copies the binary and the first two. The last two were hand-edits until
2026-08-15 and are now carried by the Yocto recipe — see the note at the end of this step.

**`PrivateTmp` is now off, deliberately.** `hostapd_cli` binds its *own* socket under `/tmp` and
hostapd replies to that path — wpa_ctrl's `CONFIG_CTRL_IFACE_CLIENT_DIR`, a compile-time default
with no runtime flag. A private `/tmp` puts that path outside hostapd's namespace, so every reply
is dropped and `hostapd_cli` hangs until it times out. That is `ConnectedStations` and
`reload_wpa_psk` — the entire device flow — failing in a way that reads as a radio fault. `/tmp`
is in `ReadWritePaths` for the same reason: `ProtectSystem=strict` would otherwise leave it
read-only and the client socket could not be created at all.

`ExecStart=/usr/bin/security_hub` and `make arm`'s `bin/securityhub-api-arm64` are different names
for the same binary; the first is what is already deployed. `make install-arm` bridges them.

### Step 9b — nginx, TLS and the trust boundary — **DONE, verified on hardware 2026-08-15**

`deploy/nginx/` holds four files, installed by `make install-nginx`:

| File | Goes to | What it is |
|---|---|---|
| `securityhub.conf` | `/etc/nginx/conf.d/` | the server blocks, TLS, the 80→443 redirect, rate-limit zones |
| `securityhub-api.conf` | `/etc/nginx/snippets/` | `/api/`, `/healthz`, `/swagger/` → `127.0.0.1:8080` |
| `securityhub-frontend.conf` | `/etc/nginx/snippets/` | the PWA at `/`, SPA fallback, cache and CSP rules |
| `generate-cert.sh` | `/etc/nginx/ssl/` | self-signed ECDSA cert with the right SANs, now that openssl is on the image |

**One origin, not two.** The PWA is served from `/` and the API from `/api/` on the
same host and port. The session cookie is `SameSite=Lax`, which only holds same-origin;
splitting the two onto separate hostnames would force `SameSite=None`, widen CORS to a
second credentialed origin, and leave the CSRF token as the only cross-site defence
instead of the second one. The split into two config files is editorial, not architectural.

**`server.host` is now `127.0.0.1`**, in `config.yaml` and as the built-in default. nginx is
the only thing that should reach the API. The default matters as much as the file: a unit
started from the wrong working directory reads no `config.yaml` at all, and `0.0.0.0` would
have put an unencrypted API on every segment.

**A pre-existing spoofing hole had to be closed for any of this to be safe.** Echo's default
`RealIP()` trusts `X-Forwarded-For` from *any* peer, and both the per-IP login rate limit and
every audit entry are keyed on it — so before this change a LAN client could send
`X-Forwarded-For: 203.0.113.99` and both rotate past the lockout and write forged addresses
into the hash-chained log. `server.New` now sets an `IPExtractor` that trusts the header only
from loopback, with private ranges explicitly **not** trusted: every segment here is RFC1918,
so Echo's default trust options would hand the decision back to the attacker. Covered by
`internal/server/proxy_test.go`, which fails loudly against the old behaviour.

Two things left deliberately off, both with the reasoning in the files: **HSTS**, because with
a self-signed certificate it removes the browser's "proceed anyway" button and strands the
operator; and the **`/swagger/` location**, which should be deleted on a production image.

**The image's nginx is a trimmed build.** `nginx -t` rejected the `http2` listen parameter with
`requires ngx_http_v2_module`, so the config is HTTP/1.1 over TLS — which costs this appliance
nothing measurable, since the PWA is a few hashed bundles cached after first load and the API is
one small JSON request at a time.

That one absence is a warning about the rest: a build missing `http_v2` may be missing other
optional modules, and each is a hard `[emerg]` rather than a degraded start. Before the next
reload, confirm what is actually compiled in:

```bash
nginx -V 2>&1 | tr ' ' '\n' | grep -E '^--with|^--without' | sort
```

Three directive groups in these configs come from modules that can be compiled out. If one is
missing, delete the lines rather than working around it — every one is defence in depth over
something the API already does for itself:

| Module | Directives | If absent |
|---|---|---|
| `ngx_http_limit_req_module` | `limit_req_zone`, `limit_req`, `limit_req_status` | delete them; the API's own per-IP and per-account limits still apply |
| `ngx_http_gzip_module` | `gzip*` in `securityhub.conf`, `gzip off` in the api snippet | delete them; the bundle is served uncompressed |
| `ngx_http_headers_module` | every `add_header` | delete them from the frontend snippet; the API sets its own headers on its own responses, but the PWA then ships without CSP — worth rebuilding nginx for |

**Closed 2026-08-15: the Yocto recipe carries the install.** `go.bb` with vendored modules and
`CGO_ENABLED=0` is in the image, and it also carries the hostapd edits §9c could not turn into an
artifact — `wpa_psk_file`, `ctrl_interface` and `ctrl_interface_group`, plus the `securityhub`
group membership on the dnsmasq lease file. The "needs a person on the hub" column above is
historical: a flash now produces a working appliance with no hand-edits. `make check-hub-daemons`
stays useful as a verification of the image, not as a substitute for it.

**Deferred by decision, not by oversight: the audit retention job.** `audit.retention_days` is
declared, defaulted and validated, and **read by nothing** — no code anywhere deletes an audit row,
so the setting is inert and retention is in practice forever. That is the accepted behaviour for
now. Two things make it more than a loop, and are why it is not a quick win for a spare afternoon:
`AuditLog.BeforeDelete` returns `ErrAuditImmutable`, so a pruning job has to go around the
append-only guard on purpose, and truncating the tail breaks the hash chain unless it records a
checkpoint (§6.4). The disk argument for doing it sooner is gone — see below. **If this stays
deferred, the honest move is to stop shipping `retention_days` as a configurable number**, since a
setting that silently does nothing is worse than an absent one.

**Superseded 2026-08-12: the disk-pressure argument is gone.** The data partition was resized from
497 MB to ~13 GB. Earlier notes here treated `firewall_generations` as something to prune alongside
the audit log because each row stores a full rendered ruleset; measured, that ruleset is **5.6 KB**
on the seeded topology, so even 50 applies a day is ~100 MB a year. Nothing else reads old
generations except `Rollback`, which is the point of keeping them. **Do not build a pruning job for
this table** — the growth is bounded in practice and the rollback history is worth more than the
space.
### Step 9c — reproducible install: what a freshly flashed image needs — **DONE 2026-08-10**

Every fault in the 2026-08-10 table below was a deployment step someone had to remember, and the
appliance had no way to say it had been forgotten. This step turns as many as possible into shipped
artifacts, and turns the rest into checks that fail loudly.

**Artifacts, all installed by `make install-all`:**

| Artifact | Goes to | Was previously |
|---|---|---|
| `deploy/config.production.yaml` | `/etc/securityhub/config.yaml` | by hand — and the dev config got installed instead |
| `deploy/security-hub-api.service` | `/etc/systemd/system/` | already shipped |
| `deploy/securityhub-tmpfiles.conf` | `/etc/tmpfiles.d/securityhub.conf` | already shipped, **but did not create `rendered/`** |
| `deploy/dnsmasq/securityhub.conf` | `/etc/dnsmasq.d/securityhub.conf` | by hand, in four separate settings |

**The tmpfiles gap was a live flash-breaking bug.** `StateDirectory=securityhub` creates
`/var/lib/securityhub` and nothing under it, the production config writes both rendered files into
`rendered/`, and `writeFileAtomic` creates its temp file in the *target directory* — so on a
freshly flashed image every psk-file and reservation write would have failed with ENOENT. It only
worked on the current appliance because the directory had been created by hand at some point.

**Three checks now stand between a mistake and a flash:**

1. `make check-deploy-agrees` (wired into `make lint`, so it runs in every build) cross-checks the
   shipped artifacts against each other: the config's `dnsmasq_reservations` against the drop-in's
   `dhcp-hostsfile`, its `dnsmasq_log` against `log-facility`, and every rendered path's directory
   against what tmpfiles creates. Verified to fail on the exact tmpfiles gap above.
2. **The preflight compares the two ends on the appliance.** `hostapd:wpa_psk_file` and
   `dnsmasq:dhcp-hostsfile` read what the daemons actually declare — globbing `/etc/hostapd/*.conf`
   and `/etc/dnsmasq.conf` + `/etc/dnsmasq.d/*.conf` — and compare it to what this process is
   configured to write. **Nothing else on the appliance compares those two.** On 2026-08-10 they
   differed for two hours while the API, hostapd and the psk file all reported success.
3. **Startup logs the resolved paths, not just the backend**, plus the config file viper actually
   read. `config.SourceFile` is empty when no file was found — which is not an error condition, so
   it was previously indistinguishable from a deliberate configuration.

**The one step no artifact can carry** is hostapd: it has no `conf.d`, so `wpa_psk_file`,
`ctrl_interface` and `ctrl_interface_group` must be edited into its main config, which belongs to
the image rather than to the API. `make check-hub-daemons` verifies them over ssh rather than
writing them. **This is the thing to put in the Yocto recipe** — it is the last hand-edit standing
between a flash and a working appliance.

#### Resolved: telling dnsmasq to re-read its reservations — **CAP_KILL + pidfile**

The problem: `SyncReservations` writes the hostsfile and then has to make dnsmasq re-read it. With
no polkit, systemd refuses `systemctl kill -s HUP dnsmasq.service` from the `securityhub` user, and
a direct signal was unavailable too — dnsmasq runs as `nobody` (observed 2026-08-10,
`/usr/bin/dnsmasq -x /run/dnsmasq.pid -7 /etc/dnsmasq.d --local-service`), and signalling a process
owned by another user needs `CAP_KILL`. The failure was silent in the worst way: **the file is
written correctly, so a static IP was recorded, reported by the API as set, and took effect only
whenever dnsmasq next restarted.** Nothing errored.

Two options were weighed — a root-owned `.path` unit watching the file, or `CAP_KILL` plus `kill(2)`
on the pidfile. **The second was taken.** `deploy/security-hub-api.service` grants `CAP_KILL` in both
`AmbientCapabilities` and `CapabilityBoundingSet`, and
[dhcp_write.go](internal/system/linux/dhcp_write.go) signals the pid from
`system.paths.dnsmasq_pid` directly, falling back to `systemctl kill` only when the pidfile route
fails — so an image that later grows a polkit rule keeps working, and one that does not never needed
one.

**The cost is real and was accepted, not avoided:** `CAP_KILL` lets the API signal *any* process on
the appliance, hostapd and systemd included, where the `.path` unit could only ever have HUPed
dnsmasq. Nothing in the process narrows it further — the capability is the whole grant. If this ever
needs tightening, the `.path` unit is the replacement, and it removes the capability rather than
supplementing it.

**The preflight still names the failure**, because a capability can be dropped by editing the unit:
`cap:kill` reports not-OK with the consequence spelled out, so the degradation appears on
`GET /system/status` instead of being discovered by an operator whose static IP silently did
nothing. It is an *optional* check — the backend genuinely works, one feature degrades — so `ready`
stays true rather than being permanently false, which would only train people to ignore it.

- **Verified on hardware 2026-08-15.** The `PrivateTmp` reasoning was derived from how wpa_ctrl
  behaves rather than from a run on the hub; it now has one behind it.

### Step 9d — the unit as the image builds it — **2026-08-13, verified on hardware 2026-08-15**

The Yocto recipe patches `deploy/security-hub-api.service` at build time, and those changes are now on
the branch. Three are keepers, one narrowed, one open.

**First-boot key generation, which closes a real hole.** `config.production.yaml` ships
`device_key: ""` because a key baked into an image is a key every appliance shares — and config
validation refuses an empty or placeholder key outside development, so a freshly flashed appliance
failed to start with nothing on hand to fix it. [security-hub-keygen.service](deploy/security-hub-keygen.service)
writes 32 bytes of urandom as hex into an `EnvironmentFile` on first boot, once, guarded by
`ConditionPathExists=!` — regenerating the key makes every enrolled TOTP authenticator
undecryptable. A failed condition still satisfies the API's `Requires=`.

Verified locally, because viper's `AutomaticEnv` + `Unmarshal` does not bind nested keys on its own:
`SECURITYHUB_SECRETS_DEVICE_KEY` resolves because `setDefaults` registers `secrets.device_key`, a
key from the real keygen command line loads as a valid production config, and an empty one is still
refused.

**The `/etc` write grants were removed.** The patch as drafted granted the `securityhub` group write
on `/etc/hostapd` and `/etc/dnsmasq.d`, with `ExecStartPre=+` chgrp/chmod and both in
`ReadWritePaths`. Nothing needs them: `hostapd_psk_file` is `/var/lib/securityhub/rendered/wpa-psk`
(what `make install-hostapd` sets), `dnsmasq_reservations` is
`/var/lib/securityhub/rendered/reservations` (what the drop-in's `dhcp-hostsfile=` reads), and
`securityhub-tmpfiles.conf` already grants ownership of both.

Removing them was not only tidying. `ExecStartPre=+/bin/chgrp securityhub /etc/hostapd/wpa_psk`
carries no `-` prefix, so on an appliance where that file does not exist — which is every appliance,
since hostapd reads the rendered path instead — a non-zero exit **fails the unit at startup**. The
grants would also have let the API's user replace `/etc/hostapd/*.conf`, the radio configuration
Step 10c established it must never write.

Note for any future image that does move a rendered file under `/etc`: `writeFileAtomic` creates its
temp file in the **target directory** and renames over the destination, so the directory needs group
write, not just the file, and the file must exist before a `chgrp` can succeed on a fresh flash.

**One `ExecStartPre` stays, and it is a different category.** `/var/log/dnsmasq.log` is a path the
API *reads*, owned and recreated by another daemon:

```
ExecStartPre=+/bin/sh -c 'touch /var/log/dnsmasq.log && chgrp securityhub /var/log/dnsmasq.log && chmod 0640 /var/log/dnsmasq.log'
```

Three things already claim that file — `securityhub-tmpfiles.conf` (`f` + `z`),
`deploy/logrotate/dnsmasq` (`create 0640 root securityhub`), and an optional preflight path check —
and none of them fires when dnsmasq recreates the log *between* boots, because tmpfiles runs at boot
and logrotate at rotation. Re-asserting on every API start is what makes it self-healing. The `+`
prefix exempts the command from the sandbox, so `ProtectSystem=strict` does not block it, and the
main process needs no write access — reading under a read-only mount is fine.

The failure this prevents is silent by construction: an unreadable log costs every observed domain
and every DHCP fingerprint, and the resolver observer reports that as an empty list rather than an
error (`logResolverProblem` deliberately never fails the pass). `make check-unit-agrees` fails if
the line goes missing or drifts from `system.paths.dnsmasq_log`, because the two were only ever
connected by someone remembering.

**The binary rename broke the install path silently.** The unit became
`ExecStart=/usr/bin/security-hub-api` while `make install-arm` still copied to
`/usr/bin/security_hub` — `status=203/EXEC`, with both files looking correct in isolation.
`make check-unit-agrees` (wired into `make lint`) now compares the unit's `ExecStart` against
`INSTALL_PATH`, fails when any `Requires=` names a unit `deploy/` does not ship, and warns on an
`ExecStartPre` writing under `/etc`. Verified to fail on both regressions.

**Open: `Conflicts=vantageos-router.service` became `After=`.** `Conflicts=` was there because
`x_tables` and `nf_tables` register independently at the same netfilter hooks — with both rulesets
live there is no evaluation order anyone can reason about, on the one box that *is* the firewall.
`After=` is right **if** that service also creates the `br-vlanN` interfaces and addresses, since
`Conflicts=` would then take the network down along with the ruleset, and the legacy table is retired
instead by `system.retire_nft_table`, which every rendered ruleset deletes. It is wrong if the
service only installs a ruleset. Settle it with `systemctl cat vantageos-router.service` and
`nft list tables`: only `table inet securityhub` should remain once the API has converged.

### Step 10 — the device flow: enrolment and observation — **DONE, verified on hardware 2026-08-15**

Two things were missing, and neither was an OS-integration gap — they were holes in the product:

1. **Nothing could create a device.** Every device came from the seed. The onboarding queue was a
   projection over rows no API call could produce, so "connect a new device" had no entry point.
   `POST /devices/enroll` is that entry point: it mints the PSK, maps it to VLAN 5, bumps the
   desired generation and returns the passphrase once with an SSID and a `WIFI:` QR payload.
   Because the response promises a working key, it waits out the reconciler window and reports
   `credential_sync` — `RegisterPSK` holds the secret in memory until `wpa_psk_file` is written,
   so a passphrase reported before convergence is one that may never reach the AP.
2. **Nothing recorded a device arriving.** `ConnectedStations` and `ActiveLeases` had existed
   since Step 4 and fed nothing but a count on `GET /system/status`. `DeviceObserver`
   (`internal/service/observer.go`) is the reconciler's mirror image: it polls both every
   `system.observe_interval_seconds` (15s) and writes `DeviceMAC`, `DeviceSession` and `IPLease`
   rows against the device the `keyid` identifies.

That second one matters more than it looks. **The classify transaction allocates an address out
of the pool so the move has something to write, but the address the device actually holds is
whatever dnsmasq chose.** Device-scoped rules — a timed internet window among them — are rendered
against `IPLease.IPAddress`, so without the observer a window opens a hole for an address nobody
has. On this appliance dnsmasq hands out `.10`–`.99` and the API allocated from the same range
independently; agreement was luck.

Both are covered by tests against scripted station/lease tables, including the two failure modes
that would hurt most on real hardware: a failed hostapd read must not close every session on the
appliance (this box still has no control socket, so that read fails on *every* pass — §2.1a), and
a reservation must not be overwritten by the address a device still holds while it waits to renew.

One deployment consequence: the seeded SSID was `SecurityHub`, which this appliance has never
broadcast. It is now **`VantageOS`**, and `seed.MigrateOnboardingSSID` renames *either* superseded
default — `SecurityHub` or the interim `VantageOS-Setup` — on databases already in the field. The
value stopped being cosmetic the moment an enrolment response started handing it to an installer.

⚠️ **The record is not the radio, and renaming it changes one database row.** Nothing converges:
`ssid=` lives in `/etc/hostapd/vantageos-hostapd.conf`, which the image owns and this API never
writes (§9c, Step 10c), and no code path anywhere restarts hostapd — the only commands this
appliance issues are `all_sta`, `deauthenticate` and `reload_wpa_psk`.

Which side is stale is not assumed. **Observed on the appliance 2026-08-13: the image had already
been renamed to `VantageOS` while the record still said `VantageOS-Setup`**, and the preflight
named both that and `security_mode`. The record was the wrong side, and it is the side this API
can fix — see Step 12b.

Had it been the other way round, closing it would have meant editing the image config and
restarting `vantageos-hostapd.service` — unavoidable, because hostapd reads config only at
startup, and that one process serves both BSSes, so `VantageOS-Guest` bounces with it for a few
seconds while stations reassociate on their own (Step 7).

### Step 10b — reassociation, or: reclassification did not reach the device — **DONE on 2026-08-10, proven on hardware**

The first real device found the hole. A device was enrolled, approved into VLAN 30, and the
database, the API and the UI all agreed it was in cloud_native. The radio did not:

```
observer: the radio has a station in a different segment than the database
  device_id=6511e1ff-… station_vlan=5 device_vlan=30
```

repeating every 15s indefinitely. **`hostapd` binds a station's dynamic VLAN at association and
never revisits it**, so `SyncAssignments` + `reload_wpa_psk` changes where that PSK lands on the
*next* association and moves nothing already on the air. Nothing in the codebase deauthenticated
anything — `grep -rn "deauth"` returned nothing — so every reclassification, including the IDS
auto-quarantine path that shares the same service, was deferred until the device happened to
reconnect on its own.

This failed in the worst available shape: silently, and with every surface reporting success. The
device kept its `192.168.5.x` lease while `GET /devices/:id` advertised the `192.168.30.x` address
the classify transaction had allocated from the pool — an address dnsmasq never issued. Device-scoped
rules are rendered against that, so a timed internet window for this device would have opened a hole
for an address nobody held, and the operator would have seen a granted window and a device with no
internet.

**The fix.** `HostapdManager` gains `Deauthenticate(ctx, mac)`; the linux implementation is
`hostapd_cli deauthenticate <mac>` (colon-formatted — `Station.MAC` is normalised bare hex, so it
is reformatted on the way out). `convergeHostapd` now reads the station table straight after
declaring the assignments and kicks any station whose reported VLAN differs from the one it was
just assigned. The device reassociates in seconds and lands in the right segment.

Three properties worth keeping:

- **It is intent, not observation.** The reconciler acts; the observer sees the same disagreement
  and still does nothing. That division is what stops a device from reclassifying itself, and it is
  why the fix went here rather than into the observer, which had the comparison first.
- **A per-station cooldown (90s).** The reconcile tick is 30s and reassociation takes seconds, so
  without it a station that is merely slow would be kicked again mid-handshake — preventing the
  reassociation the kick asked for. A device that genuinely refuses the new segment is kicked once
  per cooldown and shows up in the log rather than in a loop.
- **A failed station read deauthenticates nothing and fails no pass.** The appliance ran for weeks
  with no `ctrl_interface`, so this read failing is a state that actually happens; an empty station
  table is not evidence that everyone is correctly placed.

*Verified locally:* four tests — a stale station is kicked, a correctly placed one and one whose
PSK the database does not know are not, the cooldown holds across four consecutive passes, and an
unreadable station table leaves the generation applied with no error recorded.

**Proven on hardware 2026-08-15**, along with the rest of Step 10.

### What the first real device actually cost — 2026-08-10

Four separate faults, each of which alone would have looked like "the WiFi is broken". Recorded
because three of them were configuration, not code, and none was visible from the API:

| Fault | Symptom | Root cause |
|---|---|---|
| `PSK keyid too long` | hostapd crash-looped 26×, both radios down | `RegisterPSK` minted a 36-char UUID; hostapd's `KEYID_LEN` is a 32-byte buffer. Fixed: `system.NewPSKID` mints `psk-`+16 hex, and `validateKeyID` rejects >31. |
| `POSSIBLE-PSK-MISMATCH` | station authenticates, then fails the handshake | `wpa_psk_file` had been reverted to the hand-written `/etc/hostapd/wpa_psk` as a mitigation, so API-minted credentials were in a file hostapd never read. |
| `no PSK configured for the STA` | both radios up, nothing can associate | the rendered file hostapd was pointed at was a stale 78-byte header-only leftover. |
| entries written, file never changed | `assignments synced entries=2` while the file stayed 78 bytes | **the dev `config.yaml` had been installed as `/etc/securityhub/config.yaml`** with `backend:` hand-edited to `linux`. Every path under it was still the dev set, so the API wrote `/var/lib/securityhub/wpa-psk` while hostapd read `/var/lib/securityhub/rendered/wpa-psk`. |

The last one is the lesson. A single edited line made a wrong config look right, and the mismatch
was invisible from every surface: the API reported success, hostapd reported success, and the two
were talking about different files. **Nothing on the appliance says which config it is running.**
Worth adding, in rough order of value:

1. Log the resolved `system.paths` at startup, not just `backend`. One line would have ended this
   in the first minute.
2. A `deployment:` marker in the config, logged and surfaced on `GET /system/status`.
3. A preflight check that fails when `backend: linux` is set while paths still point at dev
   locations — the combination is never intentional.
4. `deploy/config.production.yaml` is missing `dnsmasq_log`, which dev has. Installing production
   silently drops it to the built-in default.

### A device has now run the whole flow — 2026-08-15

The forward chain is `policy drop` where the appliance's previous ruleset was `policy accept`, so
**the first real client was the first genuine test** of whether the seeded profiles enumerate
everything a device needs. They do, for the segments walked. The two hostapd prerequisites that
used to live here — `ctrl_interface` and `wpa_psk_file` — are carried by the Yocto recipe as of
Step 9, so this is no longer a checklist.

**Three capabilities of the retired ruleset the renderer still has no equivalent for.** None of
them blocked the device walk, which is exactly why they are easy to forget:

- the `cloud_allow` destination allow-list with its `CLOUD-EGRESS-ANOMALY` log rule — the
  `cloud_native` segment is currently egress-open where the old ruleset enumerated destinations;
- the `admin_ip` knob narrowing panel/SSH to one host;
- the guest bandwidth cap, which needs `tc` — absent from the image, so this one needs a recipe
  change before it can be rebuilt at all.

### Step 10c — the radio settings were never wired to anything — **DONE 2026-08-11**

Reported from the hub: changing the network name did nothing. It was not a convergence failure —
there was no convergence path at all. `PATCH /wifi/settings` validated, wrote the row, audited
`wifi.update`, bumped the desired generation and returned `200`; `convergeHostapd` syncs
`wpa_psk_file` and deauthenticates misplaced stations, and **nothing anywhere rendered `ssid`,
`channel`, `hw_mode` or `ieee80211w`**. The comment in `UpdateWiFi` claiming the settings reached
hostapd on the reconciler's next pass had never been true.

This is the same class of fault as the 2026-08-10 psk-path mismatch, minus the file: every
surface reported success and the two ends were never compared.

**Fixed as a read path, deliberately.** hostapd has no `conf.d` and its config belongs to the
image (§9c), so the API now reads that config instead of pretending to write it:

- `HostapdManager.RadioSettings` parses the config declaring `system.hostapd_interface` out of
  `/etc/hostapd/*.conf` — the interface match matters, or `wlan0`'s guest SSID gets reported as
  the per-device-PSK one. An unreadable config reports *unknown*, never zero values.
- `PATCH /wifi/settings` is **unregistered**: what remains writable is the SSID and the two
  PSK-policy fields, which do not add up to a radio-settings form while the radio is image-owned.
  The handler and service stay, with their annotations removed so the OpenAPI document does not
  describe a route the server refuses to serve. `service.UpdateWiFi` refuses `security_mode`,
  `pmf_enabled`, `pmf_required`, `channel` and `band` with `400 wifi_radio_read_only`; the three
  writable fields are the ones the API itself reads.
- `GET /wifi/settings` returns `radio{}` with `in_sync` / `divergent_fields`, and the optional
  `hostapd:ssid` preflight check puts the same divergence on `GET /system/status`. A record that
  has drifted from the image is how an installer ends up typing a passphrase at a network that is
  not on the air.
- The reconciler kick and the generation bump are gone from `UpdateWiFi`: nothing downstream
  renders these, so the bump forced a full ruleset re-apply that could not change a byte.

**What was not built, and its price.** Writing the radio config needs a managed block in a
hand-tuned per-radio file, `/etc/hostapd` added to `ReadWritePaths`, and a reload story — SIGHUP
re-advertises a beacon but a channel or `hw_mode` change needs a restart that drops every station,
including the one being onboarded. Worth doing deliberately, not as a bug fix.

**Unverified on hardware:** whether the API user can read `/etc/hostapd/*.conf` at all. If the
files are `0600 root`, `radio.readable` comes back false with the reason attached, the endpoint
still answers from the record, and the `hostapd:ssid` check reports that it cannot compare — which
is the honest degradation, but it means the divergence check is doing nothing until the files are
group-readable by `securityhub`.

### Step 11 — Suricata: the read path had no reader — **DONE 2026-08-12, verified on hardware 2026-08-15**

`SuricataReader` was implemented on both sides and called by nobody. `linux.Suricata` tailed
`eve.json` and `ParseEveTail` turned it into `RawEvent`s correctly; nothing anywhere invoked
`RecentEvents`. Every `Alert` row in the database came from the seed. The alerts half of the API —
list, filter, acknowledge, false-positive, quarantine-release, the per-device alert view — was a
complete surface over data the appliance had no way to produce.

Same shape as Step 10c: two implemented ends, no wire between them, and every surface reporting
success.

**`IDSObserver` ([idsobserver.go](internal/service/idsobserver.go)) is the third loop.** The
reconciler pushes intent outward, `DeviceObserver` pulls fact inward and is forbidden from acting
on what it sees, and this one does both — which is what "the reclassification mechanism is reused
by Suricata" has always meant. Every 15s it reads the tail, records what it finds, and then, after
the recording transaction has committed, moves any device that cleared the threshold. The action is
deliberately outside the transaction: `Classify` opens its own and kicks the reconciler, and there
is one database connection to share (§1).

| Piece | Where | Note |
|---|---|---|
| EVE alert/anomaly → `models.Alert` | `service.ParseIDSEvent` | in the service layer, because `RawEvent.Payload` is declared opaque and severity, category and event-type mapping are product decisions |
| eve `stats` → `system.IDSStats` | `linux.ParseEveStats` | behind the seam, because it is a health fact about the daemon, like `ServiceStatus` |
| idempotence | `Alert.EventKey` | SHA-256 of the EVE line, unique index, nil for seeded rows |
| attribution | `repository.DevicesByCurrentLeaseIP` | shared with the resolver observer; current leases only |

**Four decisions worth keeping:**

1. **Only the source is quarantined.** An alert is attributed in both directions so a targeted
   device shows it on its page, but acting on a destination match would isolate the device being
   scanned rather than the one misbehaving. An external scanner could otherwise walk the subnet and
   quarantine the whole house.
2. **`EventKey` is not optional.** The tail is re-read every tick and after every restart. Without
   it, one detection becomes one alert row per pass and a device that misbehaved once looks like it
   is misbehaving continuously.
3. **Auto-quarantine defaults on, at `critical` — Suricata priority 1 only.** That is where a rule
   author wrote "a trojan was detected", not "this looked odd". `ids.auto_quarantine: false`
   records every alert and leaves every move to an operator. The threshold governs the action and
   never the record.
4. **The mock stopped inventing events.** It previously returned 5–20 fresh alerts on every call,
   which under a loop is the live event simulator CLAUDE.md §14 forbids — the alert table would fill
   forever with events no device caused. It now returns nothing unless a test publishes something,
   matching the station and lease mocks: a pass over an unchanged appliance records nothing.

#### What this finally surfaces: `rules_loaded`

§3.1 recorded that the appliance's `eve.json` reported `"rules_loaded": 0` — suricata running,
wired into NFQUEUE, and incapable of detecting anything. Nothing failed and nothing logged. That
observation now has somewhere to live: `GET /system/status` carries `detection.rules_loaded`, and
the optional `suricata:rules` preflight check states the consequence outright.

**This is the load-bearing half of the whole step.** An ingest loop over an engine with no ruleset
reports "all clear" forever, and an empty alert list is indistinguishable from a quiet network
unless something reports the ruleset size next to it. Read `rules_loaded` before trusting silence.

**Where the ruleset lives, and why that is not this API's problem.** Suricata's rules are image
configuration, declared in the Yocto recipe alongside every other daemon's config. This layer
**reads and reacts** — it tails `eve.json`, records what the engine found, and at most moves a
device — and it writes no rule file, has no interface method that could, and should not grow one.
Rendering rules from the database would be the `hostapd` mistake of Step 10c in a new place: a
hand-tuned, image-owned file that a bad write takes the whole detection path down with.

What this layer *does* owe the operator is the report, and `suricata:rules` is it. An engine with
an empty ruleset is silent and healthy-looking at once, so the API states the ruleset size next to
the alerts rather than letting an empty list pass for a quiet network.

**Verified on the appliance 2026-08-13.** The loop runs, reads the log (`events_read: 37` — the log
is readable, which the `path:` check alone could not have established, since it only tests
existence), and records nothing, because all 37 records in a 300-second window are `stats` — one
every 8s, suricata's default interval. `ignored: 37` with `alerts_recorded: 0` is the correct answer
to a log containing no detections.

#### What the same pass exposed: an engine that has never seen a packet

`rules_loaded: 49268` — the §3.1 zero-rules finding is closed. But every stats record on that
appliance also carries `decoder.pkts: 0`, `capture.kernel_packets: 0` and `ips.accepted: 0`, at an
uptime of **373 days**. The engine has a full ruleset, is wired into the netfilter queue, and has
decoded **zero packets since it started**. No rule can fire.

That is the same failure class as the zero ruleset, one layer along, and the `suricata:rules` check
reported it as `ok` — because a loaded ruleset is only half the question. `suricata:traffic` is the
other half: it fails when the engine has decoded nothing, and says why.

Two things this cost, both now fixed:

- **`packets_captured` was read from `capture.kernel_packets`**, an AF_PACKET counter that stays
  zero under NFQUEUE regardless of traffic. The API would have reported 0 packets for a busy engine.
  It now reads `decoder.pkts`, which is capture-method independent, falling back to the capture
  counter for af-packet deployments.
- **Nothing compared "has rules" against "sees traffic".** Now `GET /system/status` carries both
  verdicts, and the mock reports a non-zero packet count so a healthy backend looks healthy in both.

Whether the zero is "no device has ever been on VLAN 50" — the only `IDSInspected` segment — or the
queue rules never reached the kernel is not answerable from the log. `nft list table inet securityhub`
and a device on that segment settle it.

#### Also observed: `suricata -T` fails on the image's own ruleset

The 43 `rules_failed` are all from `/etc/suricata/rules/suricata.rules` — the engine's built-in
event rules, not ET Open — and they fail because that file uses `threshold: type backoff`,
`stream-event:` and `decode-event:ethernet.unknown_ethertype` keywords the installed **7.0.13**
binary does not know. The rules file and the binary are from different Suricata versions.

The running process tolerated those 43 and loaded 49268 a year ago; `suricata -T` today ends in
`Loading signatures failed`. **Confirm a restart survives before restarting it in anger** — the
in-memory ruleset is the only one known to have loaded, and it came from a file that no longer
passes the test.

### Step 12 — the guest network was invisible from the panel — **DONE 2026-08-13, verified on hardware 2026-08-15**

Reported from the hub: the guest SSID appeared nowhere in the API. `GET /wifi/settings` described
`wlan1` only, guest visitors surfaced as an `unknown_leases` *count* on `GET /system/status`, and
the passphrase an operator hands a visitor could only be recovered by SSHing in and grepping
`/etc/hostapd/vantageos-hostapd-guest.conf`.

**Fixed as three read paths, the same shape as Step 10c and for the same reason.** Nothing here
writes the guest BSS, and `HostapdManager` gains two methods that cannot: `GuestRadioSettings` and
`GuestCredential`.

- **`system.hostapd_guest_interface`** (default `wlan0`) names the radio, and the guest lookups are
  **strict** — `SelectHostapdConfigStrict` requires a config declaring that interface and refuses
  the single-file fallback the primary path keeps. The appliance carries three hostapd configs
  (§"Step 7"), one of which serves nothing, and the fallback would have reported
  `VantageOS`'s SSID — and its `wpa_passphrase`, had it had one — as the guest network's.
  `Validate` refuses a guest interface equal to `system.hostapd_interface` for the same reason.
- **`GET /wifi/guest/clients`** projects `DHCPManager.ActiveLeases` filtered to VID 20. It creates
  no rows: the guest SSID has no per-device PSK, so there is no credential to anchor an identity
  to, and the observer's refusal to invent device rows for guest leases stands unchanged. A guest
  lease held by a MAC an enrolled device claims is excluded and logged rather than listed twice.
- **`GET /wifi/guest/credential`** returns the shared passphrase and a `WIFI:` QR payload behind
  `wifi:guest_secret:read` — operator and above, deliberately not viewer, because revealing it
  hands out network access. Every reveal appends `wifi.guest_credential_read` with the actor, the
  interface and the SSID and **never the value**; the append precedes the reveal, so a failed audit
  withholds the secret. `wpa_psk` is read as absent-with-a-reason, not printed: a 64-hex PMK is not
  a passphrase anyone can type.

**No rotation, and this is a decision, not an omission.** One `hostapd` process serves both configs
(§"Step 7"), so reloading a new guest key restarts `VantageOS` too and drops every enrolled
device. The guest passphrase is image configuration; the API reports it.

**Also fixed here: VID 20 was a reachable classify target.** `resolveTarget` checked only
`IsDeployed`, and VID 20 is deployed — so a device could be moved into guest, whereupon the
reconciler would write `vlanid=20` into `wpa_psk_file` on `wlan1`, which has no `vlan20` tagged
interface and no bridge (§2.1b). The station would have reassociated into nothing while every
surface reported the move as done. `models.VLANAssignable` now refuses it with
`409 vlan_not_assignable`.

**The seed followed the same rule.** It used to create a `Guest Device` row in VID 20, which is the
thing this step says cannot exist — and worse, that row's lease was then excluded from the guest
list as device-owned, so the endpoint was empty in dev while logging a warning on every call. The
row is gone (14 devices, not 15), the two alerts that hung off it now carry **no** device — guest
traffic the IDS sees and cannot attribute, which is the honest shape — and its DNS rows moved to a
trusted phone, since `DNSDomain.DeviceID` is not nullable. Demo guests come from
`mock.WithDemoGuests()` instead: two device-less leases the assembled mock appliance declares, so
the frontend has something to build against and the real Linux backend never sees them.

One consequence worth noting: `Observation.Changed()` counted `UnknownStations` and `UnknownLeases`,
which record nothing. With guests present that is a steady state, not a change, so the observer
logged a line every 15 seconds forever. It now counts only what was actually written — a latent
wart the guest work exposed rather than introduced, since any real guest phone would have done the
same.

*To verify on the hub:* `GET /wifi/settings` must report `guest_radio.ssid` as `VantageOS-Guest`
with `interface: wlan0` — if it echoes `VantageOS`, the strict selector found no config
declaring `wlan0` and something is wrong with `system.hostapd_guest_interface` or the config's own
`interface=` line. Then join the guest SSID from a phone and confirm it appears under
`GET /wifi/guest/clients` within one lease, with no `device_id`.

### Step 12b — a divergence the API reported and could not fix — **DONE 2026-08-13**

Reported from the hub, as the preflight's own text:

```
hostapd:ssid  optional
/etc/hostapd/vantageos-hostapd.conf declares ssid="VantageOS"; the API records
"VantageOS-Setup" and enrolment gives that one to installers (diverging: ssid, security_mode)
```

Two fields, two different problems, and the second was the interesting one.

**`ssid` was already handled.** `seed.MigrateOnboardingSSID` renames either superseded default —
`SecurityHub` or `VantageOS-Setup` — to `VantageOS` on startup, so this closes itself on the next
deploy with no operator action and no hostapd restart.

**`security_mode` had no fix at all, and that is the defect.** The API refuses to write it
(`400 wifi_radio_read_only`, Step 10c) because the image owns it — correctly. But the record still
*stores* a copy, `RadioDivergence` still compares it, and the preflight still reports it, so the
appliance was reporting a fault whose only remedy was editing the database by hand. A check with no
reachable remedy trains an operator to ignore it, which is worse than not checking.

**`service.AdoptRadioSettings` closes it in the direction the architecture already dictates**: the
radio is the source of truth for radio settings, so the record is a cache and adopts what hostapd
declares. It runs once at startup, after the backend is built, and takes exactly the fields
`RadioDivergence` flags **intersected with the ones PATCH refuses** — `security_mode`,
`pmf_enabled`, `pmf_required`, `channel`, `band`. Note the direction: this is not rendering
hostapd's config from the database, which §9c forbids and always will. It is the opposite arrow.

Three deliberate omissions:

- **`ssid` is not adopted.** It stays operator-writable, and the legacy-name migration owns the
  superseded defaults. Adopting it generally would overwrite a name an operator set — arguable,
  since such a name can never reach the radio, but that is a product decision and not this fix.
- **`band` is not adopted when the record says `dual`.** `RadioDivergence` already exempts it: the
  record describes an appliance with two radios and one config declares only its own, so adopting
  would replace a true statement with a narrower one.
- **An unreadable config adopts nothing.** "We could not tell" and "the radio declares nothing" are
  different answers, and only the second is worth writing down.

Startup is enough: drift introduced after boot is still reported live by `GET /wifi/settings` and
the preflight check. Reconcile on boot, report drift in between.

*To verify on the hub:* after deploying, `GET /wifi/settings` should return `radio.in_sync: true`
with an empty `divergent_fields`, and the startup log should carry one `adopted the radio's own
values…` line naming the fields it took.

### Step 13 — vulnerability exposure: the tenth interface, and the first one that leaves the box

Every interface up to here reads or writes something on the appliance: a log, a config file, a
kernel table, a control socket. `VulnerabilityCatalog` is the first that answers a question the
appliance cannot answer about itself — *what is publicly known about this hardware* — and the only
one that opens an outbound connection.

**Why it is behind the seam anyway.** It touches no OS facility, so "OS integration layer" is the
wrong reading of what `internal/system` is for. The right reading is the one §14 already enforces:
it is the boundary between this process and everything outside it. An outbound HTTP call belongs
there for the same reasons an `nft` exec does — it is slow, it fails in ways the domain layer has
no vocabulary for, and it must never run inside a transaction holding the single database
connection. `internal/service` asks a catalogue and is told an answer; it cannot tell NVD from a
local mirror from nothing at all.

**What runs on the appliance.**

| | |
|---|---|
| Package | `internal/system/nvd` — pure Go, `net/http`, no CGO, builds under `make arm` |
| Endpoint | `https://services.nvd.nist.gov/rest/json/cves/2.0`, `cve.nvd_base_url` |
| Credentials | none required. `cve.nvd_api_key` is optional and raises the budget |
| Budget | 5 requests / 30s unkeyed, 50 keyed. The client paces itself to one request every 6s (600ms keyed) with `golang.org/x/time/rate` and never bursts |
| Selection | `cve.source`, **not** `system.backend` — the same client is correct on the hub and on a laptop, so neither the mock nor the linux backend has anything to say about it |

**The three failure modes worth knowing before this is deployed:**

1. **NVD answers an exceeded budget with `403`, not `429`,** and no machine-readable reason. The
   client says so in the error text, because a 403 from a rejected API key and a 403 from too many
   requests look identical and the operator's next move differs. Pacing is enforced in the client
   rather than left to callers precisely so this stays rare.
2. **Its timestamps carry no zone offset** (`2021-03-04T05:06:07.000`). They are UTC; parsed with
   an explicit layout list rather than RFC3339, which would fail every one of them.
3. **A record scored by several parties** has several `cvssMetric*` entries. Taking the first would
   make a finding's severity change between refreshes with nothing about the device having changed,
   so the newest CVSS version wins and `Primary` beats `Secondary` within it.

**The rendered ruleset already permits it, and it is worth knowing why.** The request leaves from
the hub itself, not from a segment, so no VLAN's policy profile governs it — the `output` chain
does, and that chain is `policy drop` with a short accept list. It carries
`tcp dport { 53, 80, 443 }` and `udp dport { 53, 123 }` already, for the reason written above it in
the renderer: a hub that can answer packets but never start a conversation looks like a working
ruleset right up until something needs DNS. The catalogue rides that existing allowance and needed
no new rule.

The consequence to remember is the failure shape. Narrow the output chain's 443 later and every
scan returns `cve_catalog_unreachable` while every device on the hub browses normally, because
their traffic is *forwarded* and never touches `output`. Nothing in the CVE surface will point at
the firewall. If that symptom appears after a ruleset change, read the output chain before
suspecting DNS or the API key.

**What it does not do**, and none of it should be added later:

- No rule file is written, no feed is mirrored into the database, nothing is cached wholesale.
  `CVEFinding` records what matched a device *this appliance owns* — it is not a local copy of NVD.
- No device is moved. This is the same rule as Step 11's detection path in reverse: Suricata acts
  because it observed behaviour; a catalogue match is a statement about a product, and acting on it
  would let an advisory published overnight quarantine the household by morning.
- Nothing degrades except this feature. With the WAN down, findings already on file stay readable
  and `GET /cve/status` reports when they were last refreshed. §6's "administrable with no internet"
  is untouched: nothing in the identity or access layer went near this.

*To verify on the hub:* `GET /cve/status` should report `reachable: true` and a non-zero
`queries` after the first sweep (it runs a minute after startup, then every `cve.refresh_hours`).
`POST /devices/{id}/cve-scan` on a seeded camera should return findings within a few seconds; the
`suricata:rules`-style check to watch is `cve:catalog` on `GET /system/status`, which fails while
no device has ever been checked successfully.

---

## 6. Suggested order of work

**Steps 1–12 are done, and all of them have run on the appliance.** The exec runner and backend
seam, the preflight probe, `SystemController`, the read-only integrations, the apply-model
refactor, timed windows, DHCP reservations, hostapd writes, NAT, `Apply`/`Rollback`, packaging,
nginx/TLS, the device flow, Suricata ingest and the guest projection. §1, §2.4 and §3 are all
settled and implemented. **This section is no longer a plan.**

**Step 13 is implemented and tested but has not yet run against live NVD on the hub** — it is the
one item above still awaiting hardware verification, and the paragraph at the end of that step says
what to check.

The installation is reproducible from a flash: the Yocto recipe carries the binary, the units, the
config and the hostapd edits that used to be hand-work. `vantageos-resetd.service` was never built
on — `SystemController.FactoryReset` unlinks the database itself, and that has been the shipped
behaviour since Step 3.

### What is deliberately not built

Recorded as decisions so nobody re-opens them as oversights:

| | Decision |
|---|---|
| **IPv6 in the ruleset** | Not built. The renderer is IPv4-only (`ip saddr`, `lan_subnets`); on a v6-enabled uplink that bypasses every chain, not just NAT. Acceptable while the WAN is v4. **Revisit the moment the uplink gains a v6 prefix** — this is the one skip that changes from "unbuilt" to "hole" without anyone touching the code. |
| **Audit retention** | Not built. `audit.retention_days` is inert; retention is forever. See Step 9 for why the job is more than a delete loop, and for the argument that the setting should be withdrawn rather than left inert. |
| **`firewall_generations` pruning** | Deliberately never. 5.6 KB per row on a ~13 GB partition, and the rollback history is worth more than the space. |
| **Suricata rules** | Image configuration, not API work. The API reports the gap via `suricata:rules` on `GET /system/status` and writes no rule file. |
| **Live events (SSE/WebSocket)** | Out of scope by design. |

### What is still genuinely open

1. **`VLAN.ClientIsolation` enforces nothing.** Stored, seeded true on six of eight segments,
   returned in the DTO, PATCHable and audited — and no renderer or hostapd path reads it. It
   matters most in quarantine, where a device the IDS just isolated shares a bridge with one
   mid-onboarding. `hostapd ap_isolate` cannot fix it: that is BSS-level and every segment shares
   one SSID, so it would also isolate `trusted`, where phones must reach the NAS. The route is
   bridge-level — `br_netfilter` plus an `iifname X oifname X drop` per isolated segment. Until
   then this is a control that reports itself as on, which is worse than one that reports itself
   as absent.
2. **The three retired-ruleset capabilities** with no renderer equivalent: the `cloud_allow`
   destination allow-list, the `admin_ip` knob, and the guest bandwidth cap (needs `tc`, absent
   from the image).
3. **A window is written against the address the device holds when it is granted.** If DHCP moves
   the device mid-window the rule goes stale silently. Not automatic because a *reclassified*
   device's window should converge away rather than follow it, and the two cases are not yet
   distinguished.
4. **An enrolment credential never expires.** A PSK minted for a device that is never installed
   sits in `wpa_psk_file` mapped to quarantine indefinitely; only `DELETE /devices/:id/psk`
   removes it.

**The ruleset is not on this list as API work, and never was.** Suricata's rules are image
configuration, like `/etc/hostapd/*.conf` and dnsmasq's main config: the API reads what the daemon
produced and reacts to it, and nothing in `internal/system` writes a rule file. What the API owes
the operator is the *report* — `suricata:rules` on `GET /system/status` — because an engine with an
empty ruleset is silent and healthy-looking at once and nothing else on the appliance compares the
two. Same division as `hostapd:ssid` in Step 10c.
