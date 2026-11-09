package mitm

import (
	"net"
	"sync"
	"testing"
	"time"
)

// startSilentUpstream accepts TCP connections and never answers, like a
// server that takes the SYN and then hangs. Each accepted conn is reported;
// hangUp closes them all.
func startSilentUpstream(t *testing.T) (flow flowID, accepted chan struct{}, hangUp func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	accepted = make(chan struct{}, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
			accepted <- struct{}{}
		}
	}()
	hangUp = func() {
		ln.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	}
	t.Cleanup(hangUp)
	return flowFor(t, ln.Addr()), accepted, hangUp
}

func waitAccepted(t *testing.T, accepted chan struct{}, what string) {
	t.Helper()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatalf("no upstream connection for %s", what)
	}
}

// A silent upstream must not hold the flow past the handshake deadline; the
// flow then falls back to passthrough, which dials the server again.
func TestMitmTLSFlowSilentUpstreamTimesOut(t *testing.T) {
	old := upstreamHandshakeTimeout
	upstreamHandshakeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { upstreamHandshakeTimeout = old })

	cm, _ := newTestCertManager(t)
	flow, accepted, hangUp := startSilentUpstream(t)
	cli, done := runTLSFlow(t, cm, NewMitmFilter(), "silent.test", flow)

	waitAccepted(t, accepted, "the MITM handshake")
	waitAccepted(t, accepted, "the passthrough fallback")
	cli.Close()
	hangUp()
	waitClosed(t, done)
}

// A client that hangs up (or a Stop aborting the stack conn) while the
// upstream handshake is pending ends the flow without waiting for the deadline.
func TestMitmTLSFlowClientGoneDuringUpstreamHandshake(t *testing.T) {
	cm, _ := newTestCertManager(t)
	flow, accepted, _ := startSilentUpstream(t)
	cli, done := runTLSFlow(t, cm, NewMitmFilter(), "silent.test", flow)

	waitAccepted(t, accepted, "the MITM handshake")
	cli.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("flow still parked on the upstream handshake after the client left")
	}
	select {
	case <-accepted:
		t.Fatal("passthrough dialed upstream for a client that is gone")
	default:
	}
}
