package tunnel

import "testing"

func TestWireGuardLivenessWithoutAdapter(t *testing.T) {
	e := NewEngine()
	if got := e.WireGuardLastHandshake(); got != -1 {
		t.Fatalf("no adapter: WireGuardLastHandshake = %d, want -1", got)
	}
	if e.BumpWireGuard(true, true) {
		t.Fatal("no adapter: BumpWireGuard returned true")
	}

	e.SetOutboundAdapter(&fakeAdapter{})
	if got := e.WireGuardLastHandshake(); got != -1 {
		t.Fatalf("non-WireGuard adapter: WireGuardLastHandshake = %d, want -1", got)
	}
	if e.BumpWireGuard(false, false) {
		t.Fatal("non-WireGuard adapter: BumpWireGuard returned true")
	}
}
