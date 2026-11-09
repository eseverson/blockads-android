//go:build linux

package tunnel

import (
	"bytes"
	"encoding/base64"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/nqmgaming/blockads-tunnel/internal/testnet"
	"golang.org/x/sys/unix"
)

// Start (DNS-only / legacy interceptor path) over a socketpair TUN: DNS is
// answered through the upstream, a custom-blocked domain gets 0.0.0.0, and
// nothing outlives Stop.
func TestStartStopOverSocketpair(t *testing.T) {
	leakCheck(t)
	e, up := newNetEngine(t)
	h := runEngine(t, e, false)

	if !e.IsRunning() {
		t.Fatal("IsRunning = false while Start is serving")
	}
	if got := answerIPs(h.mustQuery(t, "ok.example.com", dns.TypeA)); len(got) != 1 || got[0] != "192.0.2.1" {
		t.Errorf("allowed answer = %v, want [192.0.2.1]", got)
	}
	if got := answerIPs(h.mustQuery(t, "ads.example.com", dns.TypeA)); len(got) != 1 || got[0] != "0.0.0.0" {
		t.Errorf("blocked answer = %v, want [0.0.0.0]", got)
	}
	if up.count.Load() != 1 {
		t.Errorf("upstream saw %d queries, want 1 (the blocked one must not be forwarded)", up.count.Load())
	}
	waitUntil(t, "stats", func() bool { return e.totalQueries.Load() == 2 })
	if got := e.GetStats(); got != `{"total":2,"blocked":1}` {
		t.Errorf("GetStats = %s", got)
	}

	h.stop()
	if e.IsRunning() {
		t.Error("IsRunning = true after Stop")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tunFile != nil || e.resolver != nil {
		t.Error("Stop left tunFile or resolver set")
	}
}

func TestStopBeforeStartAndDoubleStop(t *testing.T) {
	leakCheck(t)
	e, _ := newNetEngine(t)
	e.Stop()
	e.Stop()
	if e.IsRunning() {
		t.Fatal("IsRunning after Stop on a fresh engine")
	}

	h := runEngine(t, e, false)
	h.mustQuery(t, "ok.example.com", dns.TypeA)
	h.stop()
	e.Stop()
	h.stop()
}

// Stop then Start again on the same Engine: the second session gets a fresh
// resolver and TUN, and stats restart from zero.
func TestRestart(t *testing.T) {
	leakCheck(t)
	for _, full := range []bool{false, true, false} {
		e, _ := newNetEngine(t)
		for i := 0; i < 2; i++ {
			h := runEngine(t, e, full)
			h.mustQuery(t, "ok.example.com", dns.TypeA)
			waitUntil(t, "stats", func() bool { return e.totalQueries.Load() == 1 })
			h.stop()
		}
	}
}

func TestStartWhileRunningReturnsImmediately(t *testing.T) {
	e, _ := newNetEngine(t)
	h := runEngine(t, e, false)
	for _, start := range []func(){
		func() { e.Start(-1, nil, "") },
		func() { e.StartFull(-1, nil) },
	} {
		done := make(chan struct{})
		go func() { start(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("second Start blocked while the engine was running")
		}
	}
	h.mustQuery(t, "ok.example.com", dns.TypeA)
}

func TestStartBadFdFails(t *testing.T) {
	e, _ := newNetEngine(t)
	e.Start(-1, nil, "")
	if e.IsRunning() {
		t.Error("Start with an invalid fd left the engine running")
	}
	e.StartFull(-1, nil)
	if e.IsRunning() {
		t.Error("StartFull with an invalid fd left the engine running")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fullTunnelDone != nil {
		t.Error("StartFull failure left fullTunnelDone set")
	}
}

// Non-DNS packets go to the router's adapter; DirectOutbound drops them.
func TestStartRoutesNonDNSToAdapter(t *testing.T) {
	e, _ := newNetEngine(t)
	adapter := &fakeAdapter{}
	e.SetOutboundAdapter(adapter)
	h := runEngine(t, e, false)

	dst := netip.MustParseAddrPort("10.9.9.9:9999")
	h.sendUDP(t, dst, "ping")
	var pkt []byte
	waitUntil(t, "adapter packet", func() bool {
		adapter.mu.Lock()
		defer adapter.mu.Unlock()
		if len(adapter.packets) > 0 {
			pkt = adapter.packets[0]
		}
		return pkt != nil
	})
	if !bytes.Equal(pkt[16:20], dst.Addr().AsSlice()) || !bytes.HasSuffix(pkt, []byte("ping")) {
		t.Errorf("routed packet % x does not carry the datagram to %s", pkt, dst)
	}

	direct := NewDirectOutbound()
	if direct.Name() != "direct" || direct.SupportsStreams() || direct.Start() != nil {
		t.Error("DirectOutbound identity")
	}
	e.SetOutboundAdapter(direct)
	h.sendUDP(t, dst, "ping")
	h.mustQuery(t, "ok.example.com", dns.TypeA) // the loop is still alive
}

// Flag set after Start: the interceptor sees the flag but no pipe exists, so
// non-DNS packets are dropped instead of reaching the router.
func TestStartStackFlagWithoutPipeDrops(t *testing.T) {
	e, _ := newNetEngine(t)
	adapter := &fakeAdapter{}
	e.SetOutboundAdapter(adapter)
	h := runEngine(t, e, false)
	e.SetUseTcpStack(true)

	h.sendUDP(t, netip.MustParseAddrPort("10.9.9.9:9999"), "ping")
	waitUntil(t, "nil-pipe drop", func() bool { return e.interceptor.stackPipeNilDrops.Load() > 0 })
	adapter.mu.Lock()
	defer adapter.mu.Unlock()
	if len(adapter.packets) != 0 {
		t.Errorf("adapter got %d packets with the stack flag on", len(adapter.packets))
	}
}

// SetUseTcpStack(true) before Start: non-DNS traffic goes through the
// parallel gVisor stack (packet pipe + outbound writer) and is relayed.
func TestStartTcpStackRelaysTCP(t *testing.T) {
	leakCheck(t)
	ip := testnet.HostIPv4(t)
	echo := testnet.TCPEcho(t, ip)
	e, _ := newNetEngine(t)
	e.SetUseTcpStack(true)
	if !e.IsUsingTcpStack() {
		t.Fatal("IsUsingTcpStack = false")
	}
	h := runEngine(t, e, false)

	if got, err := h.echoTCP(t, echo, "hello stack"); err != nil || got != "hello stack" {
		t.Fatalf("TCP echo = %q, %v", got, err)
	}
	if got := answerIPs(h.mustQuery(t, "ok.example.com", dns.TypeA)); len(got) != 1 {
		t.Errorf("DNS still answered by the interceptor: %v", got)
	}
	if e.interceptor.stackPacketsPushed.Load() == 0 {
		t.Error("no packets pushed into the stack pipe")
	}
	// :853 is closed before any dial, so the client sees EOF right away.
	if _, err := h.echoTCP(t, netip.AddrPortFrom(ip, 853), "x"); err == nil {
		t.Error("DoT connection was relayed")
	}
	// A refused upstream dial ends the flow.
	if _, err := h.echoTCP(t, netip.AddrPortFrom(ip, closedPort(t, ip)), "x"); err == nil {
		t.Error("flow to a closed port echoed")
	}
	h.stop()
	if e.tcpStackPipe.Load() != nil {
		t.Error("Stop left the stack pipe set")
	}
}

func TestStartTcpStackRelaysUDP(t *testing.T) {
	ip := testnet.HostIPv4(t)
	echo := testnet.UDPEcho(t, ip)
	e, _ := newNetEngine(t)
	e.SetUseTcpStack(true)
	h := runEngine(t, e, false)
	if got, err := h.echoUDP(t, echo, "hello udp"); err != nil || got != "hello udp" {
		t.Fatalf("UDP echo = %q, %v", got, err)
	}
}

// With stack MITM initialized, Start registers the MITM TCP handler and the
// QUIC-suppressing UDP handler; plain TCP to a private address still relays.
func TestStartTcpStackWithMitm(t *testing.T) {
	ip := testnet.HostIPv4(t)
	if !ip.IsPrivate() {
		t.Skip("MITM passthrough to the echo server needs a private host address")
	}
	echo := testnet.TCPEcho(t, ip)
	e, _ := newNetEngine(t)
	if pem := e.StartStackMitm(t.TempDir()); pem == "" {
		t.Fatal("StartStackMitm returned no CA")
	}
	e.SetUseTcpStack(true)
	h := runEngine(t, e, false)
	if got, err := h.echoTCP(t, echo, "via mitm"); err != nil || got != "via mitm" {
		t.Fatalf("TCP echo through MITM handler = %q, %v", got, err)
	}
}

// validWgConfig is a WireGuard config that brings the adapter up (its peer
// endpoint is a local discard port, so no handshake ever completes).
func validWgConfig() string {
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	return `{"interfaceConfig":{"privateKey":"` + key(1) + `","address":["10.0.0.2/32"],"listenPort":0,"dns":["10.64.0.1"]},` +
		`"peers":[{"publicKey":"` + key(2) + `","endpoint":"127.0.0.1:9","allowedIPs":["10.64.0.0/16"]}]}`
}

// A Stop while Start is bringing up WireGuard must not leave the adapter (its
// device and protected UDP socket) attached to the stopped router.
func TestStopDuringWireGuardStartDetachesAdapter(t *testing.T) {
	for i := 0; i < 20; i++ {
		e, _ := newNetEngine(t)
		fd, cf, err := testnet.Socketpair()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { e.Start(fd, nil, validWgConfig()); close(done) }()
		spinUntilRunning(e)
		e.Stop()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Errorf("iteration %d: Start ignored a Stop issued while it was starting", i)
		}
		if a := e.GetRouter().GetAdapter(); a != nil {
			t.Errorf("iteration %d: adapter %q still attached after Stop", i, a.Name())
		}
		e.Stop()
		<-done
		cf.Close()
		closeFd(fd)
	}
}

// A WireGuard config makes Start bring up the WireGuard adapter (and apply
// split DNS); an unusable one makes Start return at once with WireGuardError set.
func TestStartWireGuardConfig(t *testing.T) {
	for name, cfg := range map[string]string{
		"valid":    validWgConfig(),
		"bad json": "{",
		"bad key":  `{"interfaceConfig":{"privateKey":"!!"},"peers":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := newNetEngine(t)
			e.SetSplitDNSZones("corp")
			fd, cf, err := testnet.Socketpair()
			if err != nil {
				t.Fatal(err)
			}
			defer cf.Close()
			defer unix.Close(fd)
			done := make(chan struct{})
			go func() { e.Start(fd, nil, cfg); close(done) }()
			if name == "valid" {
				waitUntil(t, "interceptor running", e.interceptor.IsRunning)
				adapter := e.GetRouter().GetAdapter()
				if adapter == nil || adapter.Name() != "wireguard" {
					t.Errorf("adapter = %v", adapter)
				}
				if got := e.WireGuardError(); got != "" {
					t.Errorf("WireGuardError = %q", got)
				}
				e.Stop()
				<-done
				if e.GetRouter().GetAdapter() != nil {
					t.Error("Stop left the adapter active")
				}
			} else {
				// PR #260 fails closed: an invalid WireGuard config stops the engine
				// immediately instead of falling back to DNS-only.
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for engine to fail closed")
				}
				if e.IsRunning() {
					t.Error("engine is still running after invalid WireGuard config")
				}
				if e.GetRouter().GetAdapter() != nil {
					t.Error("adapter active after invalid WireGuard config")
				}
				if e.WireGuardError() == "" {
					t.Error("WireGuardError is empty after a refused start")
				}
			}
		})
	}
}

// A TUN read error (not a Stop) ends Start's interceptor loop; the WireGuard
// adapter and parallel stack must not keep running behind a dead engine.
func TestStartTunReadErrorTearsDownSession(t *testing.T) {
	e, _ := newNetEngine(t)
	e.SetUseTcpStack(true)
	w, done := startInBackground(t, e, validWgConfig())
	waitUntil(t, "adapter attached", func() bool { return e.GetRouter().GetAdapter() != nil })
	waitUntil(t, "stack published", func() bool { return e.tcpStackPipe.Load() != nil })
	wg := e.GetRouter().GetAdapter().(*WgOutbound)

	w.Close() // EOF on the TUN read ends the interceptor loop
	waitReturned(t, done)

	if e.IsRunning() {
		t.Error("engine reports running after its TUN read loop exited")
	}
	if a := e.GetRouter().GetAdapter(); a != nil || wg.IsRunning() {
		t.Errorf("adapter %v still attached (running=%t) after the TUN failed", a, wg.IsRunning())
	}
	e.mu.Lock()
	stack := e.tcpStack
	e.mu.Unlock()
	if stack != nil || e.tcpStackPipe.Load() != nil {
		t.Error("parallel stack outlived the TUN failure")
	}
}

// StartFull likewise: when gVisor's TUN read fails, StartFull must return and
// release its stack instead of reporting a running engine over a dead tunnel.
func TestStartFullTunReadErrorEndsSession(t *testing.T) {
	e, _ := newNetEngine(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	done := make(chan struct{})
	go func() { e.StartFull(int(r.Fd()), nil); close(done) }()
	waitUntil(t, "stack published", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.tcpStack != nil
	})

	w.Close() // EOF on the TUN read stops gVisor's dispatch loop
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		e.Stop()
		<-done
		t.Fatal("StartFull kept running after its TUN read failed")
	}
	e.mu.Lock()
	leaked := e.tcpStack != nil || e.tunFile != nil || e.fullTunnelDone != nil
	e.mu.Unlock()
	if e.IsRunning() || leaked {
		t.Errorf("running=%t, stack/TUN left set=%t after the TUN failed", e.IsRunning(), leaked)
	}
}

// Zones set after the tunnel is up must still pick up the config's DNS server,
// and replies need the translation table the WireGuard start installs.
func TestSplitZonesAfterWireGuardStart(t *testing.T) {
	e, _ := newNetEngine(t)
	fd, cf, err := testnet.Socketpair()
	if err != nil {
		t.Fatal(err)
	}
	defer cf.Close()
	defer unix.Close(fd)
	done := make(chan struct{})
	go func() { e.Start(fd, nil, validWgConfig()); close(done) }()
	defer func() { e.Stop(); <-done }()
	waitUntil(t, "interceptor running", e.interceptor.IsRunning)

	e.SetSplitDNSZones("corp")
	e.mu.Lock()
	server, nat := e.resolver.SplitDNS(), e.splitNAT
	e.mu.Unlock()
	if server != "10.64.0.1" {
		t.Errorf("split DNS server = %q, want 10.64.0.1", server)
	}
	if nat == nil || !nat.srcV4.Equal(netip.MustParseAddr("10.0.0.2").AsSlice()) {
		t.Errorf("splitNAT = %+v, want source 10.0.0.2", nat)
	}
}

// The resolver's upstream sockets are protected (they bypass the tunnel), so it
// must not be pointed at the profile's DNS server, which usually lives inside the
// tunnel. Only split-DNS zones go there, through the WireGuard adapter.
func TestStartWireGuardKeepsUpstreamDNS(t *testing.T) {
	e, _ := newNetEngine(t)
	e.SetDNS("PLAIN", "1.1.1.1", "8.8.8.8", "")
	e.SetSplitDNSZones("corp")
	fd, cf, err := testnet.Socketpair()
	if err != nil {
		t.Fatal(err)
	}
	defer cf.Close()
	defer unix.Close(fd)
	done := make(chan struct{})
	go func() { e.Start(fd, nil, validWgConfig()); close(done) }()
	waitUntil(t, "interceptor running", e.interceptor.IsRunning)
	e.mu.Lock()
	primary, fallback := e.resolver.Upstreams()
	split := e.resolver.SplitDNS()
	e.mu.Unlock()
	e.Stop()
	<-done
	if primary != "1.1.1.1" || fallback != "8.8.8.8" {
		t.Errorf("upstreams = %s, %s; want the configured 1.1.1.1, 8.8.8.8", primary, fallback)
	}
	if split != "10.64.0.1" {
		t.Errorf("split DNS server = %q, want the profile DNS 10.64.0.1", split)
	}
}
