package wireguard

import (
	"bufio"
	"fmt"
	"strconv"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

// LastHandshakeUnix returns the wall-clock Unix time of the most recent
// handshake with any peer, 0 if none has completed, or -1 if the device is gone.
// Wall clock on purpose: Go's monotonic clock stops while the phone suspends,
// so wireguard-go's own timers under-count a night of deep sleep.
func (w *WgOutbound) LastHandshakeUnix() int64 {
	w.mu.Lock()
	dev := w.dev
	w.mu.Unlock()
	if dev == nil {
		return -1
	}
	uapi, err := dev.IpcGet()
	if err != nil {
		return -1
	}
	return latestHandshake(uapi)
}

// Bump rebinds the UDP socket (picking up the current default network) and
// sends a keepalive. forceHandshake also starts a fresh handshake, for keys the
// server may have dropped while the phone slept.
func (w *WgOutbound) Bump(forceHandshake bool) error {
	w.mu.Lock()
	dev := w.dev
	w.mu.Unlock()
	if dev == nil {
		return fmt.Errorf("WgOutbound stopped")
	}
	if err := dev.BindUpdate(); err != nil {
		return fmt.Errorf("BindUpdate: %w", err)
	}
	dev.SendKeepalivesToPeersWithCurrentKeypair()
	if !forceHandshake {
		return nil
	}
	uapi, err := dev.IpcGet()
	if err != nil {
		return fmt.Errorf("IpcGet: %w", err)
	}
	for _, hexKey := range peerKeys(uapi) {
		var pk device.NoisePublicKey
		if pk.FromHex(hexKey) != nil {
			continue
		}
		if peer := dev.LookupPeer(pk); peer != nil {
			_ = peer.SendHandshakeInitiation(false)
		}
	}
	return nil
}

func latestHandshake(uapi string) int64 {
	var latest int64
	sc := bufio.NewScanner(strings.NewReader(uapi))
	for sc.Scan() {
		v, ok := strings.CutPrefix(sc.Text(), "last_handshake_time_sec=")
		if !ok {
			continue
		}
		if secs, err := strconv.ParseInt(v, 10, 64); err == nil && secs > latest {
			latest = secs
		}
	}
	return latest
}

func peerKeys(uapi string) []string {
	var keys []string
	sc := bufio.NewScanner(strings.NewReader(uapi))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "public_key="); ok {
			keys = append(keys, v)
		}
	}
	return keys
}
