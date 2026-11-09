package wireguard

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func TestLatestHandshakeParsing(t *testing.T) {
	uapi := "private_key=aa\nlisten_port=1\npublic_key=bb\nlast_handshake_time_sec=0\n" +
		"public_key=cc\nlast_handshake_time_sec=1700000000\nlast_handshake_time_nsec=5\n"
	if got := latestHandshake(uapi); got != 1700000000 {
		t.Fatalf("latestHandshake = %d, want 1700000000", got)
	}
	if got := latestHandshake("private_key=aa\n"); got != 0 {
		t.Fatalf("no peers: latestHandshake = %d, want 0", got)
	}
	if got := peerKeys(uapi); len(got) != 2 || got[0] != "bb" || got[1] != "cc" {
		t.Fatalf("peerKeys = %v", got)
	}
}

func TestStoppedAdapterReportsGone(t *testing.T) {
	w, err := NewWgOutbound(tuntest.NewChannelTUN().TUN(), testIpc(), nil)
	if err != nil {
		t.Fatalf("NewWgOutbound: %v", err)
	}
	w.Stop()
	if got := w.LastHandshakeUnix(); got != -1 {
		t.Fatalf("stopped LastHandshakeUnix = %d, want -1", got)
	}
	if err := w.Bump(true, false); err == nil {
		t.Fatal("Bump on a stopped adapter returned nil")
	}
}

// A forced bump must complete a real handshake with a peer that never sent
// anything, and LastHandshakeUnix must report it in wall-clock seconds.
func TestBumpForcesHandshake(t *testing.T) {
	clientPriv, clientPub := genKey(t)
	serverPriv, serverPub := genKey(t)

	server := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer server.Close()
	if err := server.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.9.0.2/32\n", serverPriv, clientPub)); err != nil {
		t.Fatalf("server IpcSet: %v", err)
	}
	if err := server.Up(); err != nil {
		t.Fatalf("server Up: %v", err)
	}
	port := listenPort(t, server)

	client, err := NewWgOutbound(tuntest.NewChannelTUN().TUN(), fmt.Sprintf(
		"private_key=%s\nlisten_port=0\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=10.9.0.1/32\n",
		clientPriv, serverPub, port), nil)
	if err != nil {
		t.Fatalf("NewWgOutbound: %v", err)
	}
	defer client.Stop()
	if err := client.Start(); err != nil {
		t.Fatalf("client Start: %v", err)
	}
	if got := client.LastHandshakeUnix(); got != 0 {
		t.Fatalf("before handshake LastHandshakeUnix = %d, want 0", got)
	}

	before := time.Now().Unix()
	if err := client.Bump(true, false); err != nil {
		t.Fatalf("Bump: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := client.LastHandshakeUnix(); got >= before {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no handshake within 5s (LastHandshakeUnix=%d)", client.LastHandshakeUnix())
}

// After the peer endpoint roams to an address the current network can't reach
// (a LAN address learned on Wi-Fi, then a switch to cellular), a bump with
// resetEndpoints must go back to the configured endpoint and handshake again.
func TestBumpResetsRoamedEndpoint(t *testing.T) {
	clientPriv, clientPub := genKey(t)
	serverPriv, serverPub := genKey(t)

	server := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer server.Close()
	if err := server.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=10.9.0.2/32\n", serverPriv, clientPub)); err != nil {
		t.Fatalf("server IpcSet: %v", err)
	}
	if err := server.Up(); err != nil {
		t.Fatalf("server Up: %v", err)
	}
	configured := fmt.Sprintf("127.0.0.1:%d", listenPort(t, server))

	client, err := NewWgOutbound(tuntest.NewChannelTUN().TUN(), fmt.Sprintf(
		"private_key=%s\nlisten_port=0\npublic_key=%s\nendpoint=%s\nallowed_ip=10.9.0.1/32\n",
		clientPriv, serverPub, configured), nil)
	if err != nil {
		t.Fatalf("NewWgOutbound: %v", err)
	}
	defer client.Stop()
	if err := client.Start(); err != nil {
		t.Fatalf("client Start: %v", err)
	}

	// Stand-in for roaming: wireguard-go adopts whatever source address the
	// peer's packets came from, and nothing listens on this one.
	if err := client.dev.IpcSet(fmt.Sprintf("public_key=%s\nendpoint=127.0.0.1:9\n", serverPub)); err != nil {
		t.Fatalf("roam IpcSet: %v", err)
	}

	before := time.Now().Unix()
	if err := client.Bump(true, true); err != nil {
		t.Fatalf("Bump: %v", err)
	}
	if got := peerEndpoint(t, client); got != configured {
		t.Fatalf("endpoint after reset = %q, want %q", got, configured)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := client.LastHandshakeUnix(); got >= before {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no handshake within 5s (LastHandshakeUnix=%d)", client.LastHandshakeUnix())
}

func TestConfiguredEndpointsParsing(t *testing.T) {
	ipc := "private_key=aa\nlisten_port=0\npublic_key=bb\nendpoint=1.2.3.4:51820\nallowed_ip=0.0.0.0/0\n" +
		"public_key=cc\nallowed_ip=10.0.0.0/8\npublic_key=dd\nendpoint=[2001:db8::1]:51820\n"
	got := configuredEndpoints(ipc)
	want := "public_key=bb\nupdate_only=true\nendpoint=1.2.3.4:51820\n" +
		"public_key=dd\nupdate_only=true\nendpoint=[2001:db8::1]:51820\n"
	if got != want {
		t.Fatalf("configuredEndpoints =\n%q\nwant\n%q", got, want)
	}
	if got := configuredEndpoints("private_key=aa\npublic_key=bb\n"); got != "" {
		t.Fatalf("no endpoints: configuredEndpoints = %q, want empty", got)
	}
}

func peerEndpoint(t *testing.T, w *WgOutbound) string {
	t.Helper()
	uapi, err := w.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(uapi, "\n") {
		if v, ok := strings.CutPrefix(line, "endpoint="); ok {
			return v
		}
	}
	return ""
}

func genKey(t *testing.T) (priv, pub string) {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(k), hex.EncodeToString(p)
}

func listenPort(t *testing.T, d *device.Device) int {
	t.Helper()
	uapi, err := d.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var port int
	for _, line := range strings.Split(uapi, "\n") {
		if _, err := fmt.Sscanf(line, "listen_port=%d", &port); err == nil {
			return port
		}
	}
	t.Fatalf("no listen_port in %q", uapi)
	return 0
}
