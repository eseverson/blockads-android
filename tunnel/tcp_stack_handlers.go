package tunnel

import (
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
)

// ─────────────────────────────────────────────────────────────────────────────
// Phase C default flow handlers for TcpIpStack.
//
// These handlers give the stack an end-to-end packet path without any
// MITM — each terminated TCP/UDP flow is dialed out to the real
// destination via a socket-protected dialer (so it doesn't loop back
// into the VPN) and bytes are relayed. Phase D will replace the TCP
// handler with the real MITM logic for HTTPS flows; the UDP and
// fallback TCP handlers here will remain the non-HTTPS paths.
// ─────────────────────────────────────────────────────────────────────────────

const (
	flowDialTimeout = 10 * time.Second
)

// udpRelayIdleTimeout ends a relayed UDP flow after this long with no
// datagram in either direction; the app's next datagram opens a new flow.
// 60s matches tun2socks' own UDP session default and is twice the 30s NAT
// timeouts QUIC and other UDP keepalives are sized for, so live flows
// survive. A var so tests can shorten it.
var udpRelayIdleTimeout = 60 * time.Second

// newProtectedTcpHandler returns a TcpFlowHandler that forwards the
// TCP flow to its real destination with socket protection. protectFn
// may be nil in standalone / non-VPN scenarios.
func newProtectedTcpHandler(uidr UIDResolver, protectFn func(fd int) bool) TcpFlowHandler {
	return func(conn adapter.TCPConn) {
		defer conn.Close()

		flow := tcpFlowID(conn)
		uid := resolveFlowUID(uidr, ProtocolTCP, flow)

		if flow.serverIP.IsUnspecified() {
			return
		}

		// Close DNS-over-TLS (port 853) fast so Android falls back to
		// plaintext DNS on port 53 (the engine's filterable path) instead
		// of stalling on a dial to the fake DNS server. See the matching
		// gate in newMitmTcpHandler.
		if flow.serverPort == 853 {
			return
		}

		dst := net.JoinHostPort(flow.serverIP.String(), fmt.Sprintf("%d", flow.serverPort))
		dialer := &net.Dialer{
			Timeout: flowDialTimeout,
			Control: protectedControl(protectFn),
		}

		remote, err := dialer.Dial("tcp", dst)
		if err != nil {
			logf("[TcpStack] TCP uid=%d dial %s: %v", uid, dst, err)
			return
		}
		defer remote.Close()

		logf("[TcpStack] TCP uid=%d %s ↔ %s", uid, flow.appIP, dst)

		// Idle deadline on both sides so a stalled flow can't hold
		// stack goroutines forever.
		// No absolute deadline — rely on tun2socks' TCP keepalive
		// (60s idle / 30s interval / 9 probes) to clean up stuck
		// connections. Hard deadlines killed long-lived streams.
		bidiCopyFlow(conn, remote)
	}
}

// newProtectedUdpHandler returns a UdpFlowHandler that proxies the UDP
// flow directly to its destination. For Phase C this is a simple
// echo-style relay — it reads inbound datagrams from the stack,
// forwards them to the real server, and writes responses back.
//
// QUIC (UDP 443) deserves special handling later (either blocked
// per-app or full proxying with DTLS termination); Phase C just
// forwards everything to keep parity with the legacy pipeline.
func newProtectedUdpHandler(uidr UIDResolver, protectFn func(fd int) bool) UdpFlowHandler {
	idle := udpRelayIdleTimeout
	return func(conn adapter.UDPConn) {
		defer conn.Close()

		flow := udpFlowID(conn)
		uid := resolveFlowUID(uidr, ProtocolUDP, flow)

		if flow.serverIP.IsUnspecified() {
			return
		}

		dst := &net.UDPAddr{IP: flow.serverIP, Port: flow.serverPort}
		dialer := &net.Dialer{
			Timeout: flowDialTimeout,
			Control: protectedControl(protectFn),
		}
		remote, err := dialer.Dial("udp", dst.String())
		if err != nil {
			logf("[TcpStack] UDP uid=%d dial %s: %v", uid, dst, err)
			return
		}
		defer remote.Close()

		logf("[TcpStack] UDP uid=%d %s ↔ %s", uid, flow.appIP, dst)

		relayUDPFlow(conn, remote, idle)
	}
}

// protectedControl returns a net.Dialer.Control function that invokes
// the VpnService.protect() fd callback before the outbound connection
// is established, ensuring the socket doesn't itself get routed back
// into the VPN. Returns nil when protectFn is nil (standalone mode).
func protectedControl(protectFn func(fd int) bool) func(network, address string, c syscall.RawConn) error {
	if protectFn == nil {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			protectFn(int(fd))
		})
	}
}

// bidiCopyFlow copies bytes in both directions between two net.Conns
// and returns when both directions have finished. Uses TCP half-close
// semantics where available so a FIN on one direction does not abort
// the opposite direction mid-stream (same bug H1 fixed for the legacy
// proxy's bidirectionalCopy). An error (a reset, or the stack conn
// aborted by Stop) closes both conns so the other direction can't stay
// parked on a peer that never closes.
func bidiCopyFlow(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err != nil {
			a.Close()
			b.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go pipe(b, a)
	go pipe(a, b)

	wg.Wait()
}

// relayUDPFlow copies datagrams both ways until the flow has been idle
// for idle or either side fails (including the stack conn aborted by
// Stop), then closes both conns. Traffic in either direction keeps it alive.
func relayUDPFlow(app, remote net.Conn, idle time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)

	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		defer app.Close()
		defer remote.Close()
		buf := make([]byte, 32*1024)
		for {
			src.SetReadDeadline(time.Now().Add(idle))
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				return
			}
			dst.SetReadDeadline(time.Now().Add(idle))
		}
	}
	go pipe(remote, app)
	go pipe(app, remote)

	wg.Wait()
}
