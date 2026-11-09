package app.pwhs.blockads.service.vpn

import app.pwhs.blockads.data.entities.WireGuardConfig
import app.pwhs.blockads.data.entities.WireGuardInterface
import app.pwhs.blockads.data.entities.WireGuardPeer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WireGuardLivenessMonitorTest {

    private fun json(vararg keepalives: Int?) = WireGuardConfig(
        WireGuardInterface(privateKey = "k", address = listOf("10.13.13.2/32")),
        keepalives.mapIndexed { i, ka -> WireGuardPeer(publicKey = "p$i", persistentKeepalive = ka) },
    ).toJson()

    @Test
    fun `only sessions with a persistent keepalive are watched`() {
        assertTrue(WireGuardLivenessMonitor.hasKeepalive(json(25)))
        assertTrue(WireGuardLivenessMonitor.hasKeepalive(json(null, 25)))
        assertFalse(WireGuardLivenessMonitor.hasKeepalive(json(null)))
        assertFalse(WireGuardLivenessMonitor.hasKeepalive(json(0)))
        assertFalse(WireGuardLivenessMonitor.hasKeepalive(""))
        assertFalse(WireGuardLivenessMonitor.hasKeepalive("not json"))
    }

    @Test
    fun `endpoint watches fan out start and stop`() {
        val calls = mutableListOf<String>()
        fun watch(name: String) = object : VpnEndpointWatch {
            override fun start(resolvedWgConfigJson: String) { calls += "$name start $resolvedWgConfigJson" }
            override fun stop() { calls += "$name stop" }
        }
        val both = VpnEndpointWatches(watch("a"), watch("b"))
        both.start("{}")
        both.stop()
        assertEquals(listOf("a start {}", "b start {}", "a stop", "b stop"), calls)
    }
}
