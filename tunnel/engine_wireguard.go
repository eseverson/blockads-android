package tunnel

// WireGuardLastHandshake returns the wall-clock Unix time of the active
// WireGuard adapter's latest handshake, 0 if none has completed yet, or -1 when
// no WireGuard adapter is running.
func (e *Engine) WireGuardLastHandshake() int64 {
	wg := e.wireGuardAdapter()
	if wg == nil {
		return -1
	}
	return wg.LastHandshakeUnix()
}

// BumpWireGuard rebinds the WireGuard socket and sends a keepalive, plus a fresh
// handshake when forceHandshake is set. resetEndpoints first restores each peer's
// configured endpoint, undoing roaming. Returns false if no adapter is running or
// the rebind failed.
func (e *Engine) BumpWireGuard(forceHandshake, resetEndpoints bool) bool {
	wg := e.wireGuardAdapter()
	if wg == nil {
		return false
	}
	if err := wg.Bump(forceHandshake, resetEndpoints); err != nil {
		logf("WireGuard bump failed: %v", err)
		return false
	}
	return true
}

func (e *Engine) wireGuardAdapter() *WgOutbound {
	e.mu.Lock()
	router := e.router
	e.mu.Unlock()
	if router == nil {
		return nil
	}
	wg, _ := router.GetAdapter().(*WgOutbound)
	return wg
}
