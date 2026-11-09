package app.pwhs.blockads.service.vpn

import app.pwhs.blockads.service.vpn.WireGuardLivenessPolicy.Action
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WireGuardLivenessPolicyTest {

    private val start = 1_000_000L

    @Test
    fun `recent handshake is healthy`() {
        val policy = WireGuardLivenessPolicy()
        assertEquals(Action.NONE, policy.onProbe(nowSec = start + 500, lastHandshakeSec = start + 400, sessionStartSec = start))
    }

    @Test
    fun `no WireGuard adapter never acts`() {
        val policy = WireGuardLivenessPolicy()
        repeat(5) { assertEquals(Action.NONE, policy.onProbe(start + 10_000L * it, -1, start)) }
    }

    @Test
    fun `stale handshake bumps first, then restarts`() {
        val policy = WireGuardLivenessPolicy()
        assertEquals(Action.BUMP, policy.onProbe(start + 1000, start + 700, start))
        assertEquals(Action.RESTART, policy.onProbe(start + 1060, start + 700, start))
    }

    @Test
    fun `bump that recovers the tunnel avoids the restart`() {
        val policy = WireGuardLivenessPolicy()
        assertEquals(Action.BUMP, policy.onProbe(start + 1000, start + 700, start))
        assertEquals(Action.NONE, policy.onProbe(start + 1060, start + 1005, start))
        assertEquals(Action.NONE, policy.onProbe(start + 1120, start + 1005, start))
    }

    @Test
    fun `never handshaking counts from session start`() {
        val policy = WireGuardLivenessPolicy()
        assertEquals(Action.NONE, policy.onProbe(start + 60, 0, start))
        assertEquals(Action.BUMP, policy.onProbe(start + 260, 0, start))
        assertEquals(Action.RESTART, policy.onProbe(start + 320, 0, start))
    }

    @Test
    fun `a tunnel that never handshakes backs off between restarts`() {
        val policy = WireGuardLivenessPolicy(initialRestartBackoffSec = 300, maxRestartBackoffSec = 1200)
        val restarts = mutableListOf<Long>()
        var session = start
        var now = start
        while (now < start + 4 * 3600) {
            now += 60
            if (policy.onProbe(now, 0, session) == Action.RESTART) {
                restarts += now
                session = now
            }
        }
        val gaps = restarts.zipWithNext { a, b -> b - a }
        assertTrue("restarted ${restarts.size} times", restarts.size in 3..20)
        assertTrue("gaps never shrink: $gaps", gaps.zipWithNext().all { (a, b) -> b >= a })
        assertTrue("gaps capped near the max backoff: $gaps", gaps.all { it <= 1200 + 300 })
    }

    @Test
    fun `a real handshake resets the backoff`() {
        val policy = WireGuardLivenessPolicy(initialRestartBackoffSec = 300)
        assertEquals(Action.BUMP, policy.onProbe(start + 1000, start + 700, start))
        assertEquals(Action.RESTART, policy.onProbe(start + 1060, start + 700, start))
        assertEquals(Action.NONE, policy.onProbe(start + 1400, start + 1390, start + 1060))
        assertEquals(Action.BUMP, policy.onProbe(start + 2000, start + 1390, start + 1060))
        assertEquals(Action.RESTART, policy.onProbe(start + 2060, start + 1390, start + 1060))
    }

    @Test
    fun `wake forces a handshake only when keys may be stale`() {
        val policy = WireGuardLivenessPolicy()
        assertFalse(policy.shouldForceHandshake(start + 100, start + 50))
        assertTrue(policy.shouldForceHandshake(start + 500, start + 50))
        assertTrue(policy.shouldForceHandshake(start, 0))
    }
}
