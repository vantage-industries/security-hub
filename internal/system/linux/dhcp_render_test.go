package linux

import (
	"strings"
	"testing"

	"security-hub/internal/system"
)

func TestRenderReservations(t *testing.T) {
	out, err := RenderReservations([]system.Reservation{
		{MAC: "b827eb010203", IPAddress: "192.168.60.10", VLANID: 60, Hostname: "Home Assistant"},
		{MAC: "5C:E9:31:A1:B2:C3", IPAddress: "192.168.40.11", VLANID: 40, Hostname: "Tapo C200"},
	})
	if err != nil {
		t.Fatalf("RenderReservations: %v", err)
	}

	// dnsmasq only accepts colon-separated MACs; the database stores them bare.
	for _, want := range []string{
		"5c:e9:31:a1:b2:c3,192.168.40.11,Tapo-C200",
		"b8:27:eb:01:02:03,192.168.60.10,Home-Assistant",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing line %q in:\n%s", want, out)
		}
	}
	if !strings.HasPrefix(out, "# Managed by SecurityHub") {
		t.Error("rendered file should announce that hand edits are overwritten")
	}
}

// Byte-identical output for an unchanged set is what lets the writer skip the file write and
// the SIGHUP entirely; input order must not defeat that.
func TestRenderReservationsIsOrderIndependent(t *testing.T) {
	a := []system.Reservation{
		{MAC: "aabbccddeeff", IPAddress: "192.168.10.11"},
		{MAC: "001122334455", IPAddress: "192.168.10.12"},
	}
	b := []system.Reservation{a[1], a[0]}

	first, err := RenderReservations(a)
	if err != nil {
		t.Fatalf("render a: %v", err)
	}
	second, err := RenderReservations(b)
	if err != nil {
		t.Fatalf("render b: %v", err)
	}
	if first != second {
		t.Errorf("reordering the input changed the output:\n%q\nvs\n%q", first, second)
	}
}

// A display name is user-supplied and may contain anything. A comma would make dnsmasq read the
// remainder as another field and mis-assign the reservation, so names are sanitised rather than
// the reservation being dropped — losing an address assignment over a stray character would be
// a poor trade.
func TestRenderReservationsSanitisesHostnames(t *testing.T) {
	out, err := RenderReservations([]system.Reservation{
		{MAC: "aabbccddeeff", IPAddress: "192.168.10.11", Hostname: "Marek's phone, upstairs"},
	})
	if err != nil {
		t.Fatalf("RenderReservations: %v", err)
	}
	line := strings.TrimSpace(strings.Split(out, "\n")[1])
	if strings.Count(line, ",") != 2 {
		t.Fatalf("hostname leaked a separator into the line: %q", line)
	}
	if strings.ContainsAny(line[strings.LastIndex(line, ",")+1:], "', ") {
		t.Errorf("hostname was not sanitised: %q", line)
	}
}

func TestRenderReservationsOmitsEmptyHostname(t *testing.T) {
	out, err := RenderReservations([]system.Reservation{
		{MAC: "aabbccddeeff", IPAddress: "192.168.10.11"},
	})
	if err != nil {
		t.Fatalf("RenderReservations: %v", err)
	}
	line := strings.TrimSpace(strings.Split(out, "\n")[1])
	if line != "aa:bb:cc:dd:ee:ff,192.168.10.11" {
		t.Errorf("line = %q, want no trailing separator", line)
	}
}

func TestRenderReservationsRejectsBadInput(t *testing.T) {
	if _, err := RenderReservations([]system.Reservation{{MAC: "nonsense", IPAddress: "10.0.0.1"}}); err == nil {
		t.Error("an unparseable MAC should fail the render, not be written")
	}
	if _, err := RenderReservations([]system.Reservation{{MAC: "aabbccddeeff"}}); err == nil {
		t.Error("a reservation with no address should fail the render")
	}
}

func TestRenderBlockedDomains(t *testing.T) {
	out, skipped := RenderBlockedDomains([]string{"www.wp.pl", "Ads.Example.COM.", "www.wp.pl", "evil/#.com", ""})

	want := "# Managed by SecurityHub. Rendered from the database; edits are overwritten.\n" +
		"server=/ads.example.com/\n" +
		"server=/www.wp.pl/\n"
	if out != want {
		t.Errorf("rendered:\n%s\nwant:\n%s", out, want)
	}
	if len(skipped) != 2 {
		t.Errorf("skipped = %q, want the name with separators and the empty one", skipped)
	}
}
