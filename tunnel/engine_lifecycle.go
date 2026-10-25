package tunnel

import (
	"encoding/json"
	"fmt"
	"os"
	"syscall"
	"time"
)

// Start initializes the engine, configures adapters, and begins reading TUN packets.
// This call blocks until Stop() is called.
func (e *Engine) Start(fd int, protector SocketProtector, wgConfigJSON string) {
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return
	}
	e.running = true
	e.wgErr = ""
	e.session++
	gen := e.session
	e.wgDNS = ""
	e.splitNAT = nil
	e.totalQueries.Store(0)
	e.blockedQueries.Store(0)

	var protectFn func(fd int) bool
	if protector != nil {
		protectFn = func(fd int) bool {
			return protector.Protect(fd)
		}
	}
	e.protectFn = protectFn
	if pc := e.proxyClient.Load(); pc != nil && *pc != nil {
		(*pc).SetProtectFn(protectFn)
	}
	if client := e.ssClient.Load(); client != nil {
		client.SetProtectFn(protectFn)
	}
	e.resolver = NewResolver(protectFn)
	e.resolver.Configure(ParseProtocol(e.protocol), e.primaryDNS, e.fallbackDNS, e.dohURL)
	e.resolver.SetODoHRelay(e.odohRelayURL)
	e.mu.Unlock()

	dupFd, err := syscall.Dup(fd)
	if err != nil {
		logf("Failed to dup TUN fd %d: %v", fd, err)
		e.endSession(gen)
		return
	}
	if err := syscall.SetNonblock(dupFd, true); err != nil {
		logf("Failed to set TUN fd %d non-blocking: %v", dupFd, err)
	}

	tunFile := os.NewFile(uintptr(dupFd), "tun")
	if tunFile == nil {
		logf("Failed to open TUN fd %d", fd)
		e.endSession(gen)
		return
	}
	// Once published, a Stop closes tunFile and Run exits on its next read.
	if !e.publishTun(gen, tunFile) {
		logf("Engine stopped during setup")
		return
	}

	logf("Engine started, reading from TUN fd=%d", fd)

	if wgConfigJSON != "" {
		logf("WireGuard config provided, initializing...")
		if err := e.startWireGuard(gen, tunFile, wgConfigJSON); err != nil {
			// Fail closed: with no adapter every non-DNS packet is dropped, so
			// carrying on would report a running engine over a dead tunnel.
			logf("WireGuard init failed, stopping engine: %v", err)
			e.mu.Lock()
			e.wgErr = err.Error()
			e.mu.Unlock()
			e.endSession(gen)
			return
		}
	} else {
		logf("No WireGuard config, running in DNS-only mode")
	}

	if e.useTcpStack.Load() {
		if err := e.startTcpStackParallel(gen); err != nil {
			logf("TcpIpStack parallel start failed, falling back to legacy path: %v", err)
		}
	}

	e.interceptor.Run(tunFile)

	// Run also returns on a TUN read error, not just Stop(); tear the session
	// down so the adapter and stack don't outlive it and IsRunning reports
	// the dead engine.
	e.stopSession(gen)
	logf("Engine stopped")
}

// startWireGuard parses the config and brings up the WireGuard adapter on
// tunFile, attaching it only while session gen is still current.
func (e *Engine) startWireGuard(gen uint64, tunFile *os.File, wgConfigJSON string) error {
	wgCfg, err := ParseWgConfigJSON(wgConfigJSON)
	if err != nil {
		return fmt.Errorf("config parse: %w", err)
	}
	ipcConfig, err := BuildIpcConfig(wgCfg)
	if err != nil {
		return fmt.Errorf("IPC config build: %w", err)
	}
	chTun := newChannelTUN(tunFile)
	nat := newSplitDNSNAT(wgCfg.Interface.Address)
	chTun.SetRewrite(func(p []byte) []byte { return nat.inbound(p, time.Now()) })
	wgAdapter, err := NewWgOutbound(chTun, ipcConfig, e.protectFn)
	if err != nil {
		return fmt.Errorf("adapter create: %w", err)
	}
	if err := wgAdapter.Start(); err != nil {
		wgAdapter.Stop()
		return fmt.Errorf("adapter start: %w", err)
	}
	e.mu.Lock()
	current := e.session == gen
	if current {
		e.router.SetAdapter(wgAdapter)
		e.splitNAT = nat
		if len(wgCfg.Interface.DNS) > 0 {
			e.wgDNS = wgCfg.Interface.DNS[0]
			e.applySplitDNS(e.wgDNS)
		}
	}
	e.mu.Unlock()
	if !current {
		wgAdapter.Stop()
		return fmt.Errorf("engine stopped during setup")
	}
	logf("WireGuard adapter fully initialized and active")

	if len(wgCfg.Interface.DNS) > 0 {
		e.mu.Lock()
		if e.resolver != nil {
			primary := wgCfg.Interface.DNS[0]
			fallback := ""
			if len(wgCfg.Interface.DNS) > 1 {
				fallback = wgCfg.Interface.DNS[1]
			}
			e.resolver.Configure(ParseProtocol(e.protocol), primary, fallback, e.dohURL)
			logf("WireGuard upstream DNS configured: primary=%s, fallback=%s", primary, fallback)
		}
		e.mu.Unlock()
	}
	return nil
}

// WireGuardError returns why the last Start could not bring WireGuard up, or ""
// if it did or no config was given. Start returns at once in that case, so a
// caller that sees Start return checks this to tell a refused start from Stop.
func (e *Engine) WireGuardError() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.wgErr
}

// publishTun makes tunFile the engine's TUN if session gen is still current.
// Otherwise Stop() already ended the session: tunFile is closed and false is
// returned, so the caller must not use it.
func (e *Engine) publishTun(gen uint64, tunFile *os.File) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.session != gen {
		tunFile.Close()
		return false
	}
	e.tunFile = tunFile
	return true
}

// endSession marks the engine stopped and closes its TUN, unless Stop() has
// already torn session gen down (and a new Start may own the engine).
func (e *Engine) endSession(gen uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.session != gen {
		return
	}
	e.running = false
	if e.tunFile != nil {
		e.tunFile.Close()
		e.tunFile = nil
	}
}

// Stop stops the engine and cleans up all running resources.
func (e *Engine) Stop() {
	e.mu.Lock()
	e.stopAndUnlock()
}

// stopSession stops the engine only if session gen is still current, so a
// session that dies on its own cannot tear down a newer one.
func (e *Engine) stopSession(gen uint64) {
	e.mu.Lock()
	if e.session != gen {
		e.mu.Unlock()
		return
	}
	e.stopAndUnlock()
}

// stopAndUnlock is Stop's teardown; e.mu must be held and is released.
func (e *Engine) stopAndUnlock() {
	e.running = false
	// Ends the current session: a Start/StartFull still setting up sees the
	// new generation and tears down what it built instead of publishing it.
	e.session++

	if e.interceptor != nil {
		e.interceptor.Stop()
	}

	if e.router != nil {
		e.router.Stop()
	}

	stack := e.tcpStack
	e.tcpStack = nil
	pipe := e.tcpStackPipe.Swap(nil)

	fullDone := e.fullTunnelDone
	e.fullTunnelDone = nil

	if ts := e.tsManager.Swap(nil); ts != nil {
		ts.Stop()
	}

	if e.tunFile != nil {
		e.tunFile.Close()
		e.tunFile = nil
	}

	oldResolver := e.resolver
	e.resolver = nil

	e.safeSearch.ClearCache()

	e.swapFilters(nil)

	oldUdp := e.standaloneUdp
	e.standaloneUdp = nil

	oldTcp := e.standaloneTcp
	e.standaloneTcp = nil

	oldUdp6 := e.standaloneUdp6
	e.standaloneUdp6 = nil

	oldTcp6 := e.standaloneTcp6
	e.standaloneTcp6 = nil

	e.mu.Unlock()

	if oldUdp != nil {
		oldUdp.Shutdown()
	}
	if oldTcp != nil {
		oldTcp.Shutdown()
	}
	if oldUdp6 != nil {
		oldUdp6.Shutdown()
	}
	if oldTcp6 != nil {
		oldTcp6.Shutdown()
	}
	if oldResolver != nil {
		oldResolver.Shutdown()
	}
	if pipe != nil {
		pipe.Close()
	}
	if fullDone != nil {
		close(fullDone)
	}
	if stack != nil {
		stack.Stop()
	}
	e.StopTailscale()
	resetConnLogCaches()
}

// IsRunning returns whether the engine is currently running.
func (e *Engine) IsRunning() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running
}

// GetStats returns engine statistics as JSON.
func (e *Engine) GetStats() string {
	stats := Stats{
		TotalQueries:   e.totalQueries.Load(),
		BlockedQueries: e.blockedQueries.Load(),
	}
	data, _ := json.Marshal(stats)
	return string(data)
}

func (e *Engine) writeToTUN(data []byte) {
	e.mu.Lock()
	tun := e.tunFile
	e.mu.Unlock()

	if tun == nil {
		return
	}

	if _, err := tun.Write(data); err != nil {
		logf("TUN write error: %v", err)
	}
}
