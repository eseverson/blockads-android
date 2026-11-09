package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// maxStubDrain bounds the request body a locally answered request may carry
// and still keep its connection.
const maxStubDrain = 1 << 20

// writeLocalResponse answers req without contacting upstream. The request
// body is drained first so the next request on the connection is read from
// the right offset; a body too large to drain ends the connection instead.
// Reports whether the connection can serve another request.
func writeLocalResponse(w io.Writer, req *http.Request, resp *http.Response) bool {
	_, err := io.CopyN(io.Discard, req.Body, maxStubDrain+1)
	keep := err == io.EOF && !req.Close && !resp.Close
	if !keep {
		resp.Close = true
		resp.Header.Set("Connection", "close")
	}
	return resp.Write(w) == nil && keep
}

// ── Local asset server over flow ─────────────────────────────────────────────

// serveLocalAssetTLS answers a TLS connection whose SNI matches the
// local asset host. A dynamic cert is minted and the handshake is
// completed; the served body is produced entirely from in-memory
// cosmetic CSS without any upstream dial.
func serveLocalAssetTLS(conn net.Conn, clientReader io.Reader, certMgr *CertManager, hostname string) {
	tlsCfg := certMgr.GetDynamicTLSConfigForHost(hostname)
	clientTLS := tls.Server(&peekReplayConn{Conn: conn, r: clientReader}, tlsCfg)
	if err := clientTLS.Handshake(); err != nil {
		return
	}
	defer clientTLS.Close()

	rb := bufio.NewReader(clientTLS)
	for {
		req, err := http.ReadRequest(rb)
		if err != nil {
			return
		}
		if !writeLocalResponse(clientTLS, req, ServeLocalAsset(req)) {
			return
		}
	}
}

// serveLocalAssetPlaintext answers an HTTP (no TLS) request targeting
// the local asset host. Kept for symmetry; normally the local asset
// host is only accessed via HTTPS links.
func serveLocalAssetPlaintext(conn net.Conn, clientReader io.Reader) {
	rb := bufio.NewReader(clientReader)
	for {
		req, err := http.ReadRequest(rb)
		if err != nil {
			return
		}
		if !writeLocalResponse(conn, req, ServeLocalAsset(req)) {
			return
		}
	}
}

// ── MITM TLS flow ────────────────────────────────────────────────────────────

// upstreamHandshakeTimeout bounds the upstream TLS handshake so a server that
// accepts and then stays silent can't park the flow. A var so tests can shorten it.
var upstreamHandshakeTimeout = 10 * time.Second

const maxBufferedDuringHandshake = 64 * 1024

// mitmTLSFlow performs the TLS handshake with the client using our
// dynamic cert, dials the real server with TLS validation, and relays
// HTTP request/response pairs — injecting cosmetic CSS into HTML bodies
// via the shared helpers from mitm_proxy.go.
func mitmTLSFlow(
	clientConn net.Conn,
	clientReader io.Reader,
	certMgr *CertManager,
	filter *MitmFilter,
	blocker adBlockChecker,
	hostname string,
	flow flowID,
	protectFn func(fd int) bool,
) {
	rawServer, err := dialUpstream(flow, hostname, blocker, protectFn)
	if err != nil {
		return
	}

	clientCertRequested := false
	serverConn := tls.Client(rawServer, upstreamTLSConfig(hostname, &clientCertRequested))
	clientReader, clientGone, err := handshakeUpstream(serverConn, clientConn, clientReader)
	if clientGone {
		rawServer.Close()
		return
	}
	if err != nil {
		rawServer.Close()
		relayDirectPeeked(clientConn, clientReader, flow, hostname, blocker, protectFn)
		return
	}
	defer serverConn.Close()

	if state := serverConn.ConnectionState(); len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		if clientCertRequested || isExtendedValidation(leaf) {
			reason := "EV certificate"
			if clientCertRequested {
				reason = "client-certificate (mTLS) request"
			}
			logf("MITM: not filtering '%s' — %s; passthrough", hostname, reason)
			filter.BlacklistDomain(hostname)
			serverConn.Close()
			relayDirectPeeked(clientConn, clientReader, flow, hostname, blocker, protectFn)
			return
		}
	}

	tlsCfg := certMgr.GetDynamicTLSConfigForHost(hostname)
	clientTLS := tls.Server(&peekReplayConn{Conn: clientConn, r: clientReader}, tlsCfg)
	if err := clientTLS.Handshake(); err != nil {
		if clientRejectedCert(err) || isALPNMismatch(err) {
			filter.BlacklistDomain(hostname)
		}
		return
	}
	defer clientTLS.Close()

	if IsYouTubeHost(hostname) {
		logf("[YouTube] TLS handshake successful with %s — MITM active", hostname)
	}

	relayHTTPFlow(clientTLS, serverConn, hostname, filter, blocker)
}

// handshakeUpstream bounds the upstream handshake and aborts it if the client
// hangs up meanwhile (Stop included); client bytes read while watching are replayed.
func handshakeUpstream(server *tls.Conn, client net.Conn, clientReader io.Reader) (io.Reader, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), upstreamHandshakeTimeout)
	defer cancel()

	var buffered bytes.Buffer
	gone := make(chan bool, 1)
	go func() {
		buf := make([]byte, 4096)
		for buffered.Len() < maxBufferedDuringHandshake {
			n, err := clientReader.Read(buf)
			buffered.Write(buf[:n])
			if err != nil {
				var ne net.Error
				timedOut := errors.As(err, &ne) && ne.Timeout()
				if !timedOut {
					cancel()
				}
				gone <- !timedOut
				return
			}
		}
		gone <- false
	}()

	err := server.HandshakeContext(ctx)
	client.SetReadDeadline(time.Now())
	clientGone := <-gone
	client.SetReadDeadline(time.Time{})
	return io.MultiReader(&buffered, clientReader), clientGone, err
}

// clientRejectedCert reports whether the client refused our certificate (CA
// not installed, pinning); other handshake failures are transient.
func clientRejectedCert(err error) bool {
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "remote error" || opErr.Err == nil {
		return false
	}
	switch strings.TrimPrefix(opErr.Err.Error(), "tls: ") {
	case "bad certificate", "unsupported certificate", "revoked certificate",
		"expired certificate", "unknown certificate", "unknown certificate authority":
		return true
	}
	return false
}

// isALPNMismatch reports a client offering no protocol we serve (an h2-only
// gRPC client); our http/1.1-only MITM can never serve it, so it needs passthrough.
func isALPNMismatch(err error) bool {
	return strings.Contains(err.Error(), "tls: client requested unsupported application protocols")
}

// mitmHTTPFlow handles plaintext HTTP (port 80) flows. Same gates
// and injection as mitmTLSFlow but no TLS.
func mitmHTTPFlow(
	clientConn net.Conn,
	clientReader io.Reader,
	filter *MitmFilter,
	blocker adBlockChecker,
	hostname string,
	flow flowID,
	protectFn func(fd int) bool,
) {
	serverConn, err := dialUpstream(flow, hostname, blocker, protectFn)
	if err != nil {
		return
	}
	defer serverConn.Close()

	relayHTTPFlow(&peekReplayConn{Conn: clientConn, r: clientReader}, serverConn, hostname, filter, blocker)
}

// relayHTTPFlow reads HTTP requests from the client connection, forwards to
// the server, decompresses and injects into HTML responses, and supports
// local.pwhs.app sub-requests inside the same session.
func buildFlowPipeline(hostname string, filter *MitmFilter, blocker adBlockChecker) *InterceptorPipeline {
	return NewInterceptorPipeline(
		NewLocalAssetInterceptor(),
		NewModuleInterceptor(ActiveModuleStore),
		NewManifestInterceptor(defaultManifest),
		NewYouTubeInterceptor(),
		NewBlocklistInterceptor(hostname, blocker, filter),
	)
}

// relayHTTPFlow reads HTTP requests from the client connection, runs the
// interceptor pipeline, forwards to upstream, decompresses and injects into HTML responses.
func relayHTTPFlow(clientConn, serverConn net.Conn, hostname string, filter *MitmFilter, blocker adBlockChecker) {
	cr := bufio.NewReader(clientConn)
	sr := bufio.NewReader(serverConn)
	pipeline := buildFlowPipeline(hostname, filter, blocker)

	// While upstream answers, nothing reads the client, so a client that went
	// away (or whose stack conn Stop aborted) would leave the relay parked on
	// a silent upstream. A watcher peeks the client and cuts upstream loose.
	var clientGone chan error
	for {
		if clientGone != nil {
			if err := <-clientGone; err != nil {
				return
			}
			clientGone = nil
		}
		req, err := http.ReadRequest(cr)
		if err != nil {
			return
		}
		if req.Host == "" {
			req.Host = hostname
		}

		reqHost := normalizeHost(req.Host)

		if handled, resp := pipeline.ExecuteRequest(reqHost, req); handled && resp != nil {
			if !writeLocalResponse(clientConn, req, resp) {
				return
			}
			continue
		}

		if requestAcceptsHTML(req) {
			req.Header.Del("Accept-Encoding")
		} else if ae := req.Header.Get("Accept-Encoding"); ae != "" {
			req.Header.Set("Accept-Encoding", "gzip, deflate")
		}

		SanitizeRequest(req, hostname)

		if err := req.Write(serverConn); err != nil {
			return
		}
		clientGone = make(chan error, 1)
		go func(ch chan<- error) {
			_, err := cr.Peek(1)
			if err != nil {
				serverConn.Close()
			}
			ch <- err
		}(clientGone)

		resp, err := http.ReadResponse(sr, req)
		if err != nil {
			return
		}

		if resp.StatusCode == http.StatusSwitchingProtocols {
			if err := resp.Write(clientConn); err != nil {
				return
			}
			errc := make(chan error, 2)
			go func() {
				// The client-gone watcher is still peeking cr; let it finish first.
				if err := <-clientGone; err != nil {
					errc <- err
					return
				}
				_, err := io.Copy(serverConn, cr)
				errc <- err
			}()
			go func() {
				_, err := io.Copy(clientConn, sr)
				errc <- err
			}()
			<-errc
			return
		}

		pipeline.ExecuteResponse(reqHost, req, resp)

		if ShouldInjectHTML(resp.Header.Get("Content-Type")) && canInjectResponse(req, resp) {
			wrapResponseForInjection(resp)
		}
		if err := resp.Write(clientConn); err != nil {
			resp.Body.Close()
			return
		}
		resp.Body.Close()

		if resp.Close || req.Close {
			return
		}
	}
}

func canInjectResponse(req *http.Request, resp *http.Response) bool {
	if req != nil && (req.Method == http.MethodHead || req.Method == http.MethodOptions) {
		return false
	}
	if resp.StatusCode < 200 || resp.StatusCode == 204 || resp.StatusCode == 205 || resp.StatusCode == 304 {
		return false
	}
	if resp.Header.Get("Content-Length") == "0" {
		return false
	}
	return true
}

// ── Utilities ────────────────────────────────────────────────────────────────

// peekReplayConn wraps a net.Conn so Read yields bytes from the peeked
// reader first, then falls through to the connection.
type peekReplayConn struct {
	net.Conn
	r io.Reader
}

func (c *peekReplayConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

// intToStr converts a positive int to decimal ASCII without strconv
// allocation overhead in the hot path.
func intToStr(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	neg := i < 0
	if neg {
		i = -i
	}
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}
