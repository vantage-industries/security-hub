package mock

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"

	"security-hub/internal/database"
	"security-hub/internal/models"
	"security-hub/internal/repository"
	"security-hub/internal/system"
)

// FirewallRenderer is the mock system.FirewallRenderer. Render is the other acceptance-critical
// implementation in this package: it materialises real, syntactically valid
// nftables text from the rules actually in the database, because the UI previews this output and
// it is the only thing exercising the materialisation logic before a real renderer exists.
// Apply and Rollback are stubs: generation bookkeeping lives in the reconciler
// (internal/service/reconciler.go), so the mock's whole job is standing where `nft -f` will.
type FirewallRenderer struct {
	db   *gorm.DB
	opts FirewallOptions
}

// FirewallOptions carries the facts the rendered ruleset needs and the database cannot supply:
// the database models the segments behind the hub, never the uplink in front of it, the path
// the operator administers it over, or the queue the IDS listens on.
type FirewallOptions struct {
	// WANInterface is masqueraded on egress. Empty renders no postrouting chain at all, which on
	// a real appliance means no segment reaches the internet.
	WANInterface string
	// DNSInterception redirects LAN port 53 to the hub's own resolver.
	DNSInterception bool

	// ManagementInterfaces are accepted in the input chain before any other rule. On an
	// appliance that is router, access point and firewall at once, a ruleset that drops the
	// management path removes both the network and the means of repairing it.
	ManagementInterfaces []string
	// ManagementVLANInterface and ManagementPorts admit an operator who is on the LAN rather
	// than on the out-of-band path.
	ManagementVLANInterface string
	ManagementPorts         []int

	// IDSQueue is the netfilter queue Suricata reads. Inspected segments are queued to it
	// before the conntrack shortcut, so the inspector sees whole flows and not just handshakes.
	IDSQueue int
}

// joinPorts renders a port list for an nft anonymous set.
func joinPorts(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ", ")
}

// NewFirewallRenderer builds a FirewallRenderer backed by db.
//
// db is only the fallback: every query resolves its handle through database.FromContext, so work
// done inside a caller's transaction joins it rather than opening a second one. Apply runs as step
// 4 of the reclassification transaction, and with SetMaxOpenConns(1) a second handle
// would block on the connection pool forever — no error, no timeout.
func NewFirewallRenderer(db *gorm.DB, opts FirewallOptions) *FirewallRenderer {
	return &FirewallRenderer{db: db, opts: opts}
}

var _ system.FirewallRenderer = (*FirewallRenderer)(nil)

// Render walks the active ruleset and emits an `inet securityhub` table.
//
// "Active" is repository.ActiveFirewallRules and nothing else — nothing
// deletes an expired row, so any other predicate here would let a long-dead rule leak into the
// preview and drift from what GET /firewall/rules reports as enforced.
//
// Every per-VLAN and per-device rule lands in the forward chain: this product is router, access
// point and IDS in one box, so every packet a FirewallRule governs is routed
// through the hub, never destined for or originating on the hub itself. input and output exist
// so the table declares all three required hooks, and carry a fixed baseline that protects
// the hub's own services (DNS/DHCP, loopback) rather than rows materialised from the database.
// input additionally queues IDS-inspected segments to Suricata, same as forward: DNS interception
// (DNSInterception) answers LAN queries locally, which means that traffic never enters forward at
// all and was otherwise invisible to the inspector regardless of what the database says about it.
func (f *FirewallRenderer) Render(ctx context.Context) (string, error) {
	now := time.Now().UTC()

	var vlanRows []models.VLAN
	if err := database.FromContext(ctx, f.db).WithContext(ctx).
		Where("is_deployed = ?", true).
		Order("vid asc").
		Find(&vlanRows).Error; err != nil {
		return "", fmt.Errorf("load deployed vlans: %w", err)
	}
	vlans := make(map[uint]models.VLAN, len(vlanRows))
	subnets := make([]string, 0, len(vlanRows))
	for _, v := range vlanRows {
		vlans[v.VID] = v
		subnets = append(subnets, v.SubnetCIDR)
	}
	// Sorted independently of query order: determinism must not depend on AutoMigrate's insertion
	// order surviving unchanged forever.
	sort.Strings(subnets)

	var rules []models.FirewallRule
	if err := database.FromContext(ctx, f.db).WithContext(ctx).
		Scopes(repository.ActiveFirewallRules(now)).
		Order("priority asc, id asc").
		Find(&rules).Error; err != nil {
		return "", fmt.Errorf("load active firewall rules: %w", err)
	}

	deviceAddr, err := f.currentDeviceAddresses(ctx, rules)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("table inet securityhub {\n")

	hasLANSet := len(subnets) > 0
	if hasLANSet {
		b.WriteString("\tset lan_subnets {\n")
		b.WriteString("\t\ttype ipv4_addr\n")
		b.WriteString("\t\tflags interval\n")
		fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(subnets, ", "))
		b.WriteString("\t}\n\n")
	}

	// One timed-access set per segment whose policy denies the internet by default. They are
	// declared here, empty, and never populated by the renderer: their contents are grants with
	// live countdowns, and rendering elements into them would reset every device's remaining
	// time on an unrelated firewall change. The reconciler fills them, and refills them after an
	// apply — nft replaces a table wholesale, which empties every set it contains.
	//
	// A segment that permits the internet outright needs no set unless a grant names it.
	referenced := windowSetsReferenced(rules, vlans, deviceAddr)
	for _, vlan := range vlanRows {
		if !segmentUsesWindows(vlan, rules) && !referenced[vlan.VID] {
			continue
		}
		fmt.Fprintf(&b, "\tset %s_window {\n", vlan.Name)
		b.WriteString("\t\ttype ipv4_addr\n")
		b.WriteString("\t\tflags timeout\n")
		b.WriteString("\t}\n\n")
	}

	// The input chain protects the hub's own services. It drops by default and then admits only
	// what a router/AP/IDS must answer on the LAN side: DNS, DHCP and NTP for clients, ICMP for
	// diagnosability, and the management path. Nothing here is materialised from the database —
	// FirewallRule governs traffic *through* the hub, not traffic terminating on it.
	//
	// The management rules come FIRST, before anything that could go wrong further down. On a
	// box that is router, access point and firewall at once, a ruleset that drops management
	// takes away both the network and the means of repairing it — the operator would have to
	// walk to the appliance with a serial cable. Ordering them first costs nothing and removes
	// the worst outcome.
	b.WriteString("\tchain input {\n")
	b.WriteString("\t\ttype filter hook input priority 0; policy drop;\n")
	for _, iface := range f.opts.ManagementInterfaces {
		fmt.Fprintf(&b, "\t\tiifname %q accept comment \"management path — must precede every other rule\"\n", iface)
	}
	b.WriteString("\t\tct state established,related accept\n")
	b.WriteString("\t\tct state invalid drop\n")
	b.WriteString("\t\tiif \"lo\" accept\n")
	for _, vlan := range vlanRows {
		if vlan.InterfaceName == "" {
			continue
		}
		fmt.Fprintf(&b, "\t\tiifname %q udp dport { 53, 67, 123 } accept comment \"dns/dhcp/ntp for %s\"\n",
			vlan.InterfaceName, vlan.Name)
		fmt.Fprintf(&b, "\t\tiifname %q tcp dport 53 accept comment \"dns over tcp for %s\"\n",
			vlan.InterfaceName, vlan.Name)
		fmt.Fprintf(&b, "\t\tiifname %q ip daddr 224.0.0.251 udp dport 5353 accept comment \"mdns observation for %s\"\n",
			vlan.InterfaceName, vlan.Name)
		fmt.Fprintf(&b, "\t\tiifname %q ip daddr 239.255.255.250 udp dport 1900 accept comment \"ssdp observation for %s\"\n",
			vlan.InterfaceName, vlan.Name)
	}
	// Management over a trusted segment, for an operator who is on the LAN rather than on the
	// out-of-band path.
	if f.opts.ManagementVLANInterface != "" && len(f.opts.ManagementPorts) > 0 {
		fmt.Fprintf(&b, "\t\tiifname %q tcp dport { %s } accept comment \"management from the trusted segment\"\n",
			f.opts.ManagementVLANInterface, joinPorts(f.opts.ManagementPorts))
	}
	b.WriteString("\t\ticmp type { echo-request, destination-unreachable, time-exceeded } accept\n")
	b.WriteString("\t}\n\n")

	renderForwardPath(&b, vlanRows, rules, vlans, deviceAddr, hasLANSet)

	// The output chain governs traffic the hub itself originates, and it must not strand the
	// appliance. A bare `policy drop` with only established,related accepted would leave the hub
	// unable to resolve a name, sync a clock or fetch a rule update — it could answer packets but
	// never start a conversation, which looks like a working ruleset right up until something
	// needs DNS.
	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype filter hook output priority 0; policy drop;\n")
	b.WriteString("\t\tct state established,related accept\n")
	b.WriteString("\t\toif \"lo\" accept\n")
	b.WriteString("\t\tudp dport { 53, 123 } accept comment \"upstream dns and ntp\"\n")
	b.WriteString("\t\ttcp dport { 53, 80, 443 } accept comment \"upstream dns, rule and package updates\"\n")
	b.WriteString("\t\tudp dport { 67, 68 } accept comment \"dhcp: serve LAN clients, lease the WAN address\"\n")
	b.WriteString("\t\ticmp type { echo-request, echo-reply } accept\n")
	b.WriteString("\t}\n")

	f.renderIDSQueue(&b, vlanRows)

	f.renderNAT(ctx, &b, hasLANSet)

	b.WriteString("}\n")

	return b.String(), nil
}

// renderNAT emits the two nat chains. The hub is the router — there is no separate one — so
// without a masquerade the filter chains can be entirely correct while no segment reaches the
// internet, which is a failure that reads as a routing problem rather than a firewall one.
//
// Masquerade is mechanism, not policy: the forward chain already decides who may reach the
// internet, so this deliberately does not re-express that and only rewrites the source of whatever
// got that far.
//
// Both chains match on `ip saddr`, which in the inet family matches IPv4 only — consistent with
// lan_subnets and with the rest of this table, and a known limit of the current design rather than
// a property of NAT.
func (f *FirewallRenderer) renderNAT(ctx context.Context, b *strings.Builder, hasLANSet bool) {
	// Interception rewrites the destination, so it belongs in prerouting ahead of routing. It
	// catches plain DNS only: DoH and DoT never touch port 53, and denying them is a policy
	// question for the forward chain, not something NAT can do.
	if f.opts.DNSInterception && hasLANSet {
		b.WriteString("\n\tchain prerouting {\n")
		b.WriteString("\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
		b.WriteString("\t\tip saddr @lan_subnets udp dport 53 redirect to :53 comment \"dns interception\"\n")
		b.WriteString("\t\tip saddr @lan_subnets tcp dport 53 redirect to :53 comment \"dns interception\"\n")
		b.WriteString("\t}\n")
	}

	if f.opts.WANInterface == "" {
		slog.WarnContext(ctx, "firewall: no WAN interface configured; "+
			"rendering without a masquerade chain — no segment will reach the internet")
		return
	}

	b.WriteString("\n\tchain postrouting {\n")
	b.WriteString("\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	// Constrained to LAN sources where the set exists: the hub's own egress already carries the
	// WAN address, so masquerading it would be a no-op that hides what the rule is actually for.
	if hasLANSet {
		fmt.Fprintf(b, "\t\tip saddr @lan_subnets oifname %q masquerade comment \"wan egress\"\n",
			f.opts.WANInterface)
	} else {
		fmt.Fprintf(b, "\t\toifname %q masquerade comment \"wan egress\"\n", f.opts.WANInterface)
	}
	b.WriteString("\t}\n")
}

// currentDeviceAddresses resolves the one address a device-scoped rule can be matched on: the IP
// of its current lease (repository.CurrentLease). A device between leases (never onboarded fully,
// or mid-reclassification) renders without an address match rather than failing the whole
// preview — see renderForwardRule.
func (f *FirewallRenderer) currentDeviceAddresses(ctx context.Context, rules []models.FirewallRule) (map[string]string, error) {
	seen := make(map[string]bool)
	ids := make([]string, 0)
	for _, r := range rules {
		if r.Scope == models.ScopeDevice && r.DeviceID != nil && !seen[*r.DeviceID] {
			seen[*r.DeviceID] = true
			ids = append(ids, *r.DeviceID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}

	var leases []models.IPLease
	if err := database.FromContext(ctx, f.db).WithContext(ctx).
		Scopes(repository.CurrentLease).
		Where("device_id IN ?", ids).
		Find(&leases).Error; err != nil {
		return nil, fmt.Errorf("load current leases for device-scoped rules: %w", err)
	}

	addr := make(map[string]string, len(leases))
	for _, l := range leases {
		addr[l.DeviceID] = l.IPAddress
	}
	return addr, nil
}

// renderForwardRule renders one FirewallRule as a single nft rule line, or "" if the rule carries
// no expressible match at all (which still means it renders as inert rather than dropping the row
// from the preview).
//
// Direction picks which side of the flow the rule's Scope constrains and which side DstZone
// constrains: for egress and inter_vlan traffic the packet originates in the rule's VLAN/device
// (saddr) and DstZone names where it is going (daddr); for ingress the packet originates in
// DstZone (saddr) and the rule's VLAN/device is the destination (daddr). This is the one place
// that interpretation is fixed, so translation stays consistent rule to rule.
func renderForwardRule(rule models.FirewallRule, vlans map[uint]models.VLAN, deviceAddr map[string]string, hasLANSet bool, verdict string) string {
	var src, dst string
	switch rule.Direction {
	case models.DirectionIngress:
		src = zoneExpr("saddr", rule.DstZone, vlans, hasLANSet)
		dst = scopeExpr("daddr", rule, vlans, deviceAddr)
	default: // egress, inter_vlan
		src = scopeExpr("saddr", rule, vlans, deviceAddr)
		dst = zoneExpr("daddr", rule.DstZone, vlans, hasLANSet)
		if rule.Direction == models.DirectionInterVLAN && dst == "" && hasLANSet {
			dst = "ip daddr @lan_subnets"
		}
	}

	proto := protocolExpr(rule.Protocol, rule.DstPort)

	comment := fmt.Sprintf("rule:%d origin:%s", rule.ID, rule.Origin)
	if rule.DstDomain != "" {
		comment += " domain:" + rule.DstDomain
	}

	// A timed grant matches set membership instead of the literal address, so the rule is
	// permanent and the *membership* expires: the kernel owns the countdown, and a hung process
	// cannot leave a device with indefinite internet. Only the source match is substituted —
	// destination, protocol and port still constrain the grant, or a window meant for a vendor
	// cloud would accept everything the device sends, every other segment included.
	if isTimedWindow(rule) {
		if vlan, ok := windowVLANFor(rule, vlans, deviceAddr); ok {
			src = fmt.Sprintf("ip saddr @%s_window", vlan.Name)
			if vlan.InterfaceName != "" {
				src = fmt.Sprintf("iifname %q %s", vlan.InterfaceName, src)
			}
			comment += " timed window"
		}
	}

	parts := make([]string, 0, 6)
	for _, p := range []string{src, dst, proto} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	parts = append(parts, verdict, "comment", strconv.Quote(comment))

	return strings.Join(parts, " ")
}

// zoneExpr renders the nft match for a symbolic DstZone (PolicyRule/FirewallRule.DstZone)
// against field ("saddr" or "daddr", chosen by renderForwardRule).
//
// - "internet" means "not any local subnet": the negated lan_subnets set, so it always tracks
// the deployed VLAN table instead of a hand-maintained list going stale.
// - "vlan:N" resolves to that VLAN's own subnet.
// - "any" (or empty) is unrestricted and contributes no match at all.
func zoneExpr(field, zone string, vlans map[uint]models.VLAN, hasLANSet bool) string {
	switch {
	case zone == "" || zone == "any":
		return ""
	case zone == "internet":
		if !hasLANSet {
			return "" // no deployed VLAN has a subnet to exclude, so "not local" is simply "any"
		}
		return fmt.Sprintf("ip %s != @lan_subnets", field)
	case strings.HasPrefix(zone, "vlan:"):
		vid, err := strconv.ParseUint(strings.TrimPrefix(zone, "vlan:"), 10, 32)
		if err != nil {
			return ""
		}
		vlan, ok := vlans[uint(vid)]
		if !ok {
			return "" // references an undeployed or unknown VLAN; render as unrestricted rather than fail
		}
		if iface := vlan.InterfaceName; iface != "" {
			return fmt.Sprintf("%s %q", ifaceKeyword(field), iface)
		}
		return fmt.Sprintf("ip %s %s", field, vlan.SubnetCIDR)
	default:
		return ""
	}
}

// scopeExpr renders the nft match for the rule's own Scope (vlan or device) against field.
func scopeExpr(field string, rule models.FirewallRule, vlans map[uint]models.VLAN, deviceAddr map[string]string) string {
	switch rule.Scope {
	case models.ScopeVLAN:
		if rule.VLANID == nil {
			return ""
		}
		vlan, ok := vlans[*rule.VLANID]
		if !ok {
			return ""
		}
		// Interface beats subnet wherever the segment has one. A device can configure an
		// address belonging to another segment; it cannot arrive on another interface, so the
		// iifname/oifname match is the one an attacker on the LAN cannot forge.
		if iface := vlan.InterfaceName; iface != "" {
			return fmt.Sprintf("%s %q", ifaceKeyword(field), iface)
		}
		return fmt.Sprintf("ip %s %s", field, vlan.SubnetCIDR)
	case models.ScopeDevice:
		if rule.DeviceID == nil {
			return ""
		}
		ip, ok := deviceAddr[*rule.DeviceID]
		if !ok {
			return "" // no current lease to match on; the rule still renders, just unaddressed
		}
		return fmt.Sprintf("ip %s %s", field, ip)
	default:
		return ""
	}
}

// protocolExpr renders the protocol/port portion. ICMP has no ports; a protocol without an
// explicit port matches the whole protocol rather than being dropped from the rule.
func protocolExpr(protocol string, port *int) string {
	if protocol == "" {
		return ""
	}
	proto := strings.ToLower(protocol)
	if proto == "icmp" {
		return "ip protocol icmp"
	}
	if port != nil {
		return fmt.Sprintf("%s dport %d", proto, *port)
	}
	return fmt.Sprintf("meta l4proto %s", proto)
}

// Apply pretends to install ruleset as generation. It touches neither the kernel nor the
// database — the reconciler owns every piece of bookkeeping, and the real implementation will
// be a bare subprocess exec with no database handle to hold.
func (f *FirewallRenderer) Apply(ctx context.Context, generation int, ruleset string) error {
	// TODO(system): pipe ruleset into `nft -f -` (an atomic whole-ruleset replace, never
	// incremental edits) once this stops being a mock.
	slog.InfoContext(ctx, "mock firewall: apply", "generation", generation, "bytes", len(ruleset))
	return nil
}

// Confirm is a no-op: the mock arms no dead-man switch, because it never puts a ruleset
// anywhere that could strand anyone.
func (f *FirewallRenderer) Confirm(ctx context.Context, generation int) {
	slog.InfoContext(ctx, "mock firewall: generation confirmed", "generation", generation)
}

// Installed always reports true: the mock puts nothing in a kernel, so nothing can remove it.
func (f *FirewallRenderer) Installed(ctx context.Context) (bool, error) { return true, nil }

// Rollback confirms generation exists and is replayable. It never re-applies anything to a real
// ruleset; the real implementation would replay RenderedRuleset via `nft -f`.
func (f *FirewallRenderer) Rollback(ctx context.Context, generation int) error {
	var gen models.FirewallGeneration
	err := database.FromContext(ctx, f.db).WithContext(ctx).Where("generation = ?", generation).First(&gen).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return fmt.Errorf("firewall generation %d not found", generation)
	}
	if err != nil {
		return fmt.Errorf("load firewall generation %d: %w", generation, err)
	}

	// TODO(system): re-apply gen.RenderedRuleset via `nft -f` once this stops being a mock.
	return nil
}

// ifaceKeyword maps an address field to the matching interface keyword: a source address is an
// inbound interface, a destination address an outbound one.
func ifaceKeyword(field string) string {
	if field == "saddr" {
		return "iifname"
	}
	return "oifname"
}

// segmentUsesWindows reports whether a segment needs a timed-access set: it does when its
// policy denies internet egress, since a window is the exception to that denial. A segment that
// permits the internet outright has nothing to grant, and declaring an empty set for it would
// leave a kernel object no rule ever reads.
func segmentUsesWindows(vlan models.VLAN, rules []models.FirewallRule) bool {
	for _, r := range rules {
		if r.Scope != models.ScopeVLAN || r.VLANID == nil || *r.VLANID != vlan.VID {
			continue
		}
		if r.Direction == models.DirectionEgress && r.DstZone == "internet" && r.Action != models.ActionAccept {
			return true
		}
	}
	return false
}

// nft -c rejects a reference to an undeclared set, so every segment a grant names needs one.
func windowSetsReferenced(rules []models.FirewallRule, vlans map[uint]models.VLAN, deviceAddr map[string]string) map[uint]bool {
	out := make(map[uint]bool)
	for _, r := range rules {
		if !isTimedWindow(r) {
			continue
		}
		if vlan, ok := windowVLANFor(r, vlans, deviceAddr); ok {
			out[vlan.VID] = true
		}
	}
	return out
}

// isTimedWindow reports whether a rule is a timed grant the renderer should express as set
// membership. Ingress is excluded: there the rule's own scope is the *destination*, so
// substituting a source set would match the wrong side of the flow.
func isTimedWindow(rule models.FirewallRule) bool {
	return rule.ExpiresAt != nil &&
		rule.Scope == models.ScopeDevice &&
		rule.DeviceID != nil &&
		rule.Direction != models.DirectionIngress
}

// windowVLANFor resolves the segment a timed grant belongs to, by matching the rule's address
// against the device's current lease. A grant whose device has since moved renders as an
// ordinary rule rather than pointing at a set in a segment it has left.
func windowVLANFor(rule models.FirewallRule, vlans map[uint]models.VLAN, deviceAddr map[string]string) (models.VLAN, bool) {
	ip, ok := deviceAddr[*rule.DeviceID]
	if !ok || ip != rule.DstIP {
		return models.VLAN{}, false
	}
	for _, vlan := range vlans {
		if inSubnet(ip, vlan.SubnetCIDR) {
			return vlan, true
		}
	}
	return models.VLAN{}, false
}

func inSubnet(ip, cidr string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	return prefix.Contains(addr)
}

func (f *FirewallRenderer) renderIDSQueue(b *strings.Builder, vlanRows []models.VLAN) {
	var inspected []models.VLAN
	for _, vlan := range vlanRows {
		if vlan.IDSInspected && vlan.InterfaceName != "" {
			inspected = append(inspected, vlan)
		}
	}
	if len(inspected) == 0 {
		return
	}

	b.WriteString("\n\tchain ids_input {\n")
	fmt.Fprintf(b, "\t\ttype filter hook input priority %d; policy accept;\n", idsQueuePriority)
	for _, vlan := range inspected {
		fmt.Fprintf(b, "\t\tiifname %q queue flags bypass to %d comment \"ids inspection (input): %s\"\n",
			vlan.InterfaceName, f.opts.IDSQueue, vlan.Name)
	}
	b.WriteString("\t}\n")

	b.WriteString("\n\tchain ids_forward {\n")
	fmt.Fprintf(b, "\t\ttype filter hook forward priority %d; policy accept;\n", idsQueuePriority)
	for _, vlan := range inspected {
		fmt.Fprintf(b, "\t\tiifname %q queue flags bypass to %d comment \"ids inspection: %s\"\n",
			vlan.InterfaceName, f.opts.IDSQueue, vlan.Name)
		fmt.Fprintf(b, "\t\toifname %q queue flags bypass to %d comment \"ids inspection: %s\"\n",
			vlan.InterfaceName, f.opts.IDSQueue, vlan.Name)
		if strings.HasPrefix(vlan.InterfaceName, "br-") && vlan.SubnetCIDR != "" {
			fmt.Fprintf(b, "\t\tip saddr %s ip daddr %s queue flags bypass to %d comment \"ids inspection (intra-vlan): %s\"\n",
				vlan.SubnetCIDR, vlan.SubnetCIDR, f.opts.IDSQueue, vlan.Name)
		}
	}
	b.WriteString("\t}\n")
}

const idsQueuePriority = 10

func renderForwardPath(b *strings.Builder, vlanRows []models.VLAN, rules []models.FirewallRule,
	vlans map[uint]models.VLAN, deviceAddr map[string]string, hasLANSet bool) {
	from := make(map[uint][]string, len(vlanRows))
	to := make(map[uint][]string, len(vlanRows))
	var unplaced []string

	for _, rule := range rules {
		vid, placed := ruleSegment(rule, vlans, deviceAddr)
		if rule.Direction == models.DirectionIngress {
			line := renderForwardRule(rule, vlans, deviceAddr, hasLANSet, string(rule.Action))
			if placed {
				to[vid] = append(to[vid], line)
			} else {
				unplaced = append(unplaced, line)
			}
			continue
		}
		verdict := string(rule.Action)
		if rule.Action == models.ActionAccept {
			verdict = "goto to_dispatch"
		}
		line := renderForwardRule(rule, vlans, deviceAddr, hasLANSet, verdict)
		if placed {
			from[vid] = append(from[vid], line)
		} else {
			unplaced = append(unplaced, line)
		}
	}

	b.WriteString("\tchain forward {\n")
	b.WriteString("\t\ttype filter hook forward priority 0; policy drop;\n")
	b.WriteString("\t\tct state established,related accept\n")
	for _, line := range unplaced {
		fmt.Fprintf(b, "\t\t%s\n", line)
	}
	for _, vlan := range vlanRows {
		if match := segmentMatch("saddr", vlan); match != "" {
			fmt.Fprintf(b, "\t\t%s jump from_%s\n", match, vlan.Name)
		}
	}
	b.WriteString("\t}\n")

	for _, vlan := range vlanRows {
		if segmentMatch("saddr", vlan) == "" {
			continue
		}
		fmt.Fprintf(b, "\n\tchain from_%s {\n", vlan.Name)
		for _, line := range from[vlan.VID] {
			fmt.Fprintf(b, "\t\t%s\n", line)
		}
		b.WriteString("\t}\n")
	}

	b.WriteString("\n\tchain to_dispatch {\n")
	for _, vlan := range vlanRows {
		if match := segmentMatch("daddr", vlan); match != "" && len(to[vlan.VID]) > 0 {
			fmt.Fprintf(b, "\t\t%s goto to_%s\n", match, vlan.Name)
		}
	}
	b.WriteString("\t\taccept\n")
	b.WriteString("\t}\n")

	for _, vlan := range vlanRows {
		if segmentMatch("daddr", vlan) == "" || len(to[vlan.VID]) == 0 {
			continue
		}
		fmt.Fprintf(b, "\n\tchain to_%s {\n", vlan.Name)
		for _, line := range to[vlan.VID] {
			fmt.Fprintf(b, "\t\t%s\n", line)
		}
		b.WriteString("\t\taccept\n")
		b.WriteString("\t}\n")
	}
	b.WriteString("\n")
}

func segmentMatch(field string, vlan models.VLAN) string {
	if vlan.InterfaceName != "" {
		return fmt.Sprintf("%s %q", ifaceKeyword(field), vlan.InterfaceName)
	}
	if vlan.SubnetCIDR != "" {
		return fmt.Sprintf("ip %s %s", field, vlan.SubnetCIDR)
	}
	return ""
}

func ruleSegment(rule models.FirewallRule, vlans map[uint]models.VLAN, deviceAddr map[string]string) (uint, bool) {
	switch rule.Scope {
	case models.ScopeVLAN:
		if rule.VLANID == nil {
			return 0, false
		}
		_, ok := vlans[*rule.VLANID]
		return *rule.VLANID, ok
	case models.ScopeDevice:
		if rule.DeviceID == nil {
			return 0, false
		}
		ip, ok := deviceAddr[*rule.DeviceID]
		if !ok {
			return 0, false
		}
		for vid, vlan := range vlans {
			if inSubnet(ip, vlan.SubnetCIDR) {
				return vid, true
			}
		}
	}
	return 0, false
}
