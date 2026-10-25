package tunnel

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var (
	appV4    = net.IPv4(100, 64, 100, 2).To4()
	vpnDNSV4 = net.IPv4(100, 64, 100, 1).To4()
	wgV4     = net.IPv4(10, 13, 13, 2).To4()
	serverV4 = net.IPv4(10, 13, 13, 1).To4()
)

func splitQuery(t *testing.T, src, dst net.IP, port uint16) *DNSQueryInfo {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion("tabby.stuntkitty.net.", dns.TypeA)
	payload, _ := m.Pack()
	var pkt []byte
	if src.To4() != nil {
		pkt = buildIPv4UDPPacket(src, dst, port, 53, payload)
	} else {
		pkt = buildIPv6UDPPacket(src, dst, port, 53, payload)
	}
	info := ParseTUNPacket(pkt, len(pkt))
	if info == nil {
		t.Fatal("ParseTUNPacket rejected the query")
	}
	return info
}

func TestSplitDNSNATRoundTrip(t *testing.T) {
	n := newSplitDNSNAT([]string{"10.13.13.2/32"})
	now := time.Now()
	q := splitQuery(t, appV4, vpnDNSV4, 41000)

	out := n.outbound(q, serverV4, now)
	sent := ParseTUNPacket(out, len(out))
	if sent == nil || !sent.SourceIP.Equal(wgV4) || sent.SourcePort != 41000 || !sent.DestIP.Equal(serverV4) || sent.DestPort != 53 {
		t.Fatalf("outbound = %+v, want 10.13.13.2:41000 -> 10.13.13.1:53", sent)
	}

	answer := []byte("dns-answer-bytes")
	reply := buildIPv4UDPPacket(serverV4, wgV4, 53, 41000, answer)
	got := n.inbound(reply, now.Add(time.Second))
	if bytes.Equal(got, reply) {
		t.Fatal("reply to a pending query was not rewritten")
	}
	if src := net.IP(got[12:16]); !src.Equal(vpnDNSV4) {
		t.Errorf("rewritten source = %v, want %v", src, vpnDNSV4)
	}
	if dst := net.IP(got[16:20]); !dst.Equal(appV4) {
		t.Errorf("rewritten destination = %v, want %v", dst, appV4)
	}
	if sp, dp := binary.BigEndian.Uint16(got[20:22]), binary.BigEndian.Uint16(got[22:24]); sp != 53 || dp != 41000 {
		t.Errorf("rewritten ports = %d -> %d, want 53 -> 41000", sp, dp)
	}
	if !bytes.Equal(got[28:], answer) {
		t.Errorf("payload = %q, want %q", got[28:], answer)
	}
	if !ipv4HeaderChecksumOK(got) {
		t.Error("rewritten IPv4 header checksum is wrong")
	}

	// The entry is consumed: a duplicate reply passes through untouched.
	if again := n.inbound(reply, now.Add(time.Second)); !bytes.Equal(again, reply) {
		t.Error("second reply was rewritten")
	}
}

func TestSplitDNSNATLeavesOtherTrafficAlone(t *testing.T) {
	n := newSplitDNSNAT([]string{"10.13.13.2/32"})
	now := time.Now()
	n.outbound(splitQuery(t, appV4, vpnDNSV4, 41001), serverV4, now)

	for name, pkt := range map[string][]byte{
		"other server":  buildIPv4UDPPacket(net.IPv4(192, 168, 1, 1).To4(), wgV4, 53, 41001, []byte("x")),
		"other port":    buildIPv4UDPPacket(serverV4, wgV4, 53, 41999, []byte("x")),
		"not from 53":   buildIPv4UDPPacket(serverV4, wgV4, 5353, 41001, []byte("x")),
		"tcp":           tcpPacket(serverV4, wgV4),
		"short garbage": {0x45, 0x00},
		"empty":         {},
	} {
		if got := n.inbound(pkt, now); !bytes.Equal(got, pkt) {
			t.Errorf("%s: packet was rewritten", name)
		}
	}
	reply := buildIPv4UDPPacket(serverV4, wgV4, 53, 41001, []byte("x"))
	if got := n.inbound(reply, now.Add(splitDNSEntryTTL+time.Second)); !bytes.Equal(got, reply) {
		t.Error("reply after the entry expired was rewritten")
	}
}

func TestSplitDNSNATIPv6AndMissingFamily(t *testing.T) {
	appV6, vpnV6 := net.ParseIP("fd00::2"), net.ParseIP("fd00::1")
	server6, wg6 := net.ParseIP("fd13::1"), net.ParseIP("fd13::2")

	v4only := newSplitDNSNAT([]string{"10.13.13.2/32"})
	if out := v4only.outbound(splitQuery(t, appV6, vpnV6, 42000), server6, time.Now()); out != nil {
		t.Fatal("v4-only interface built an IPv6 query")
	}

	n := newSplitDNSNAT([]string{"10.13.13.2/32", "fd13::2/128"})
	now := time.Now()
	out := n.outbound(splitQuery(t, appV6, vpnV6, 42000), server6, now)
	sent := ParseTUNPacket(out, len(out))
	if sent == nil || !sent.SourceIP.Equal(wg6) || !sent.DestIP.Equal(server6) {
		t.Fatalf("outbound = %+v, want [fd13::2] -> [fd13::1]", sent)
	}
	got := n.inbound(buildIPv6UDPPacket(server6, wg6, 53, 42000, []byte("v6-answer")), now)
	if src, dst := net.IP(got[8:24]), net.IP(got[24:40]); !src.Equal(vpnV6) || !dst.Equal(appV6) {
		t.Errorf("rewritten = %v -> %v, want %v -> %v", src, dst, vpnV6, appV6)
	}
}

func tcpPacket(src, dst net.IP) []byte {
	pkt := buildIPv4UDPPacket(src, dst, 53, 41001, []byte("x"))
	pkt[9] = 6
	return pkt
}

func ipv4HeaderChecksumOK(pkt []byte) bool {
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return sum == 0xffff
}
