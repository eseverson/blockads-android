package app.pwhs.blockads.service.vpn

import app.pwhs.blockads.data.entities.WireGuardConfig
import app.pwhs.blockads.data.entities.WireGuardInterface
import app.pwhs.blockads.data.entities.WireGuardPeer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.UnknownHostException

class WireGuardEndpointWatcherTest {

    private fun config(vararg peers: WireGuardPeer) =
        WireGuardConfig(WireGuardInterface(privateKey = "k", address = listOf("10.13.13.2/32")), peers.toList())

    private fun peer(key: String, endpoint: String?) = WireGuardPeer(publicKey = key, endpoint = endpoint)

    private fun dns(vararg entries: Pair<String, List<String>>): (String) -> List<String> {
        val map = entries.toMap()
        return { host -> map[host] ?: throw UnknownHostException(host) }
    }

    @Test
    fun `endpoint whose name now resolves elsewhere is stale`() {
        val stale = staleWireGuardEndpoints(
            configured = config(peer("A", "vpn.example.com:51820")),
            inUse = config(peer("A", "97.113.83.188:51820")),
            resolve = dns("vpn.example.com" to listOf("97.113.82.198")),
        )
        assertEquals(listOf("vpn.example.com:51820 was 97.113.83.188, now [97.113.82.198]"), stale)
    }

    @Test
    fun `address still among the name's records is not stale`() {
        // Round-robin records: the tunnel picked one of several, and the others must not trigger a restart.
        val stale = staleWireGuardEndpoints(
            configured = config(peer("A", "vpn.example.com:51820")),
            inUse = config(peer("A", "198.51.100.2:51820")),
            resolve = dns("vpn.example.com" to listOf("198.51.100.1", "198.51.100.2", "2001:db8::1")),
        )
        assertTrue(stale.isEmpty())
    }

    @Test
    fun `failed or empty lookup is not stale`() {
        // A transient DNS failure on a fresh network says nothing about the endpoint; restarting would only cause churn.
        val stale = staleWireGuardEndpoints(
            configured = config(peer("A", "gone.example.com:51820"), peer("B", "empty.example.com:51820")),
            inUse = config(peer("A", "198.51.100.2:51820"), peer("B", "198.51.100.3:51820")),
            resolve = dns("empty.example.com" to emptyList()),
        )
        assertTrue(stale.isEmpty())
    }

    @Test
    fun `literal endpoints and endpoint-less peers are never looked up`() {
        val stale = staleWireGuardEndpoints(
            configured = config(
                peer("A", "198.51.100.2:51820"),
                peer("B", "[2001:db8::1]:51820"),
                peer("C", null),
            ),
            inUse = config(peer("A", "198.51.100.2:51820"), peer("B", "[2001:db8::1]:51820"), peer("C", null)),
            resolve = { error("unexpected lookup of $it") },
        )
        assertTrue(stale.isEmpty())
    }

    @Test
    fun `peers are matched by public key, and peers missing from the running tunnel are skipped`() {
        val stale = staleWireGuardEndpoints(
            configured = config(peer("B", "b.example.com:51820"), peer("A", "a.example.com:51820"), peer("C", "c.example.com:1")),
            inUse = config(peer("A", "198.51.100.1:51820"), peer("B", "198.51.100.9:51820")),
            resolve = dns(
                "a.example.com" to listOf("198.51.100.1"),
                "b.example.com" to listOf("198.51.100.2"),
                "c.example.com" to listOf("198.51.100.3"),
            ),
        )
        assertEquals(listOf("b.example.com:51820 was 198.51.100.9, now [198.51.100.2]"), stale)
    }

    @Test
    fun `hostname the tunnel could not resolve at start is stale once it resolves`() {
        // VpnTunnelBuilder passes the hostname through when resolution fails, which wireguard-go rejects.
        val stale = staleWireGuardEndpoints(
            configured = config(peer("A", "vpn.example.com:51820")),
            inUse = config(peer("A", "vpn.example.com:51820")),
            resolve = dns("vpn.example.com" to listOf("198.51.100.1")),
        )
        assertEquals(listOf("vpn.example.com:51820 was vpn.example.com, now [198.51.100.1]"), stale)
    }
}
