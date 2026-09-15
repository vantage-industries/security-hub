package backend

import (
	"reflect"
	"testing"

	"security-hub/internal/config"
	"security-hub/internal/system"
)

// A nil DB is fine here: the implementations that take one only store it, resolving the live
// handle through database.FromContext at call time.
func testOptions() Options {
	return Options{DeviceKey: "test-key", Hostname: "test-host"}
}

// Every interface must be populated. A nil entry would surface as a panic on the first request
// touching that capability, which is exactly the failure this test exists to prevent — and it
// catches an interface added to system.Set but forgotten in a backend.
func assertComplete(t *testing.T, set system.Set) {
	t.Helper()
	v := reflect.ValueOf(set)
	for i := range v.NumField() {
		if v.Field(i).IsNil() {
			t.Errorf("system.Set.%s is nil", v.Type().Field(i).Name)
		}
	}
}

func TestNewMockBackendIsComplete(t *testing.T) {
	set, err := New(config.BackendMock, testOptions())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	assertComplete(t, set)
}

// An empty backend name means "unset", which must resolve to mock rather than to an error, so a
// config predating this field still starts.
func TestNewEmptyNameDefaultsToMock(t *testing.T) {
	set, err := New("", testOptions())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	assertComplete(t, set)
}

// On Linux this exercises the real factory; elsewhere it exercises the documented fallback. Both
// must yield a complete set, which is what keeps `system.backend: linux` in a shared config.yaml
// from breaking development on macOS.
func TestNewLinuxBackendIsComplete(t *testing.T) {
	set, err := New(config.BackendLinux, testOptions())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	assertComplete(t, set)
}

func TestNewRejectsUnknownBackend(t *testing.T) {
	if _, err := New("nftables-someday", testOptions()); err == nil {
		t.Fatal("expected an unknown backend name to be rejected")
	}
}
