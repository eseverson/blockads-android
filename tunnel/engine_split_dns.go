package tunnel

import (
	"encoding/binary"
	"net"
	"sync"
	"time"
)

const splitDNSEntryTTL = 10 * time.Second

// splitDNSNAT translates split-zone queries so they can cross the tunnel. The
// app asks the VPN's DNS address from its TUN address, which the WireGuard
// server drops as a source outside the peer's AllowedIPs; the query leaves from
// the interface address instead, and the reply is rewritten back to the address
// and port the app is waiting on.
type splitDNSNAT struct {
	mu      sync.Mutex
	srcV4   net.IP
	srcV6   net.IP
	pending map[splitDNSKey]splitDNSEntry
}

type splitDNSKey struct {
	v6   bool
	port uint16
}

type splitDNSEntry struct {
	appIP   net.IP
	queried net.IP
	server  net.IP
	expires time.Time
}

func newSplitDNSNAT(addresses []string) *splitDNSNAT {
	n := &splitDNSNAT{pending: make(map[splitDNSKey]splitDNSEntry)}
	for _, a := range addresses {
		ip, _, err := net.ParseCIDR(a)
		if err != nil {
			ip = net.ParseIP(a)
		}
		switch {
		case ip == nil:
		case ip.To4() != nil && n.srcV4 == nil:
			n.srcV4 = ip.To4()
		case ip.To4() == nil && n.srcV6 == nil:
			n.srcV6 = ip
		}
	}
	return n
}

// outbound returns the packet to inject into WireGuard for q, or nil when the
// interface has no address of the server's family.
func (n *splitDNSNAT) outbound(q *DNSQueryInfo, server net.IP, now time.Time) []byte {
	v6 := server.To4() == nil
	src := n.srcV4
	if v6 {
		src = n.srcV6
	}
	if src == nil {
		return nil
	}
	n.mu.Lock()
	if len(n.pending) > 256 {
		for k, e := range n.pending {
			if now.After(e.expires) {
				delete(n.pending, k)
			}
		}
	}
	// The app's source port is unique among its open sockets, all bound to the
	// TUN address, so it identifies the reply.
	n.pending[splitDNSKey{v6, q.SourcePort}] = splitDNSEntry{
		appIP:   append(net.IP(nil), q.SourceIP...),
		queried: append(net.IP(nil), q.DestIP...),
		server:  server,
		expires: now.Add(splitDNSEntryTTL),
	}
	n.mu.Unlock()
	if v6 {
		return buildIPv6UDPPacket(src, server, q.SourcePort, 53, q.RawDNSPayload)
	}
	return buildIPv4UDPPacket(src, server.To4(), q.SourcePort, 53, q.RawDNSPayload)
}

// inbound rewrites a decrypted packet from WireGuard if it answers a pending
// split-zone query, and returns every other packet unchanged.
func (n *splitDNSNAT) inbound(pkt []byte, now time.Time) []byte {
	v6, hdr, ok := udpFrom53(pkt)
	if !ok {
		return pkt
	}
	dstPort := binary.BigEndian.Uint16(pkt[hdr+2 : hdr+4])
	key := splitDNSKey{v6, dstPort}
	n.mu.Lock()
	entry, found := n.pending[key]
	if found && entry.server.Equal(packetSrc(pkt, v6)) {
		delete(n.pending, key)
	} else {
		found = false
	}
	n.mu.Unlock()
	if !found || now.After(entry.expires) {
		return pkt
	}
	udpLen := int(binary.BigEndian.Uint16(pkt[hdr+4 : hdr+6]))
	if udpLen < udpHeaderSize || hdr+udpLen > len(pkt) {
		return pkt
	}
	payload := pkt[hdr+udpHeaderSize : hdr+udpLen]
	if v6 {
		return buildIPv6UDPPacket(entry.queried, entry.appIP, 53, dstPort, payload)
	}
	return buildIPv4UDPPacket(entry.queried, entry.appIP, 53, dstPort, payload)
}

// udpFrom53 reports whether pkt is a UDP datagram with source port 53, and
// where its UDP header starts.
func udpFrom53(pkt []byte) (v6 bool, udpOffset int, ok bool) {
	if len(pkt) < 1 {
		return false, 0, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < ipv4HeaderSize {
			return false, 0, false
		}
		udpOffset = int(pkt[0]&0x0f) * 4
		if pkt[9] != 17 || udpOffset < ipv4HeaderSize || len(pkt) < udpOffset+udpHeaderSize {
			return false, 0, false
		}
	case 6:
		udpOffset = ipv6HeaderSize
		if len(pkt) < udpOffset+udpHeaderSize || pkt[6] != 17 {
			return false, 0, false
		}
		v6 = true
	default:
		return false, 0, false
	}
	return v6, udpOffset, binary.BigEndian.Uint16(pkt[udpOffset:udpOffset+2]) == 53
}

func packetSrc(pkt []byte, v6 bool) net.IP {
	if v6 {
		return net.IP(pkt[8:24])
	}
	return net.IP(pkt[12:16])
}
