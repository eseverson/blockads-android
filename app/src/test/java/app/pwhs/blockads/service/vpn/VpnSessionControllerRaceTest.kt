package app.pwhs.blockads.service.vpn

import app.pwhs.blockads.service.VpnState
import io.mockk.verify
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Overlapping lifecycle calls: stop racing start, superseded shutdowns, revoke and destroy. */
@OptIn(ExperimentalCoroutinesApi::class)
class VpnSessionControllerRaceTest {

    private fun session(block: suspend TestScope.(VpnSessionFixture) -> Unit) = runTest {
        block(VpnSessionFixture(this))
    }

    private fun TestScope.startRunning(f: VpnSessionFixture) {
        f.controller.start()
        advanceUntilIdle()
        assertEquals(VpnState.RUNNING, f.state)
        f.events.clear()
    }

    @Test
    fun `stop during STARTING ends STOPPED`() = session { f ->
        f.configGate = CompletableDeferred()
        f.controller.start()
        runCurrent()
        f.controller.stop()
        advanceUntilIdle()
        f.configGate!!.complete(Unit)
        advanceUntilIdle()
        f.finalizeStops()
        assertEquals(VpnState.STOPPED, f.state)
    }

    @Test
    fun `stop during STARTING ends STOPPED when stopSelf destroys the service`() = session { f ->
        f.configGate = CompletableDeferred()
        f.destroyOnStopSelf = true
        f.controller.start()
        runCurrent()
        f.controller.stop()
        advanceUntilIdle()
        f.finalizeStops()
        assertEquals(VpnState.STOPPED, f.state)
    }

    @Test
    fun `a stop while establish is in flight closes the tunnel it returns`() = session { f ->
        f.onEstablish = { f.controller.stop() }
        f.controller.start()
        advanceUntilIdle()
        f.finalizeStops()
        assertEquals(VpnState.STOPPED, f.state)
        verify { f.tunnels.single().close() }
        assertFalse(f.events.any { it.startsWith("startTunnel") })
        assertEquals(listOf(false), f.vpnEnabledWrites)
    }

    @Test
    fun `a superseded stop does not close the new session's tunnel`() = session { f ->
        startRunning(f)
        f.controller.stop()
        f.controller.start()
        advanceUntilIdle()
        verify { f.tunnels.first().close() }
        verify(exactly = 0) { f.tunnels.last().close() }
        assertEquals(VpnState.RUNNING, f.state)
    }

    @Test
    fun `stop during retry backoff ends STOPPED`() = session { f ->
        f.tunnelResults += listOf(TunnelResult.Failure, f.success())
        f.controller.start()
        runCurrent()
        assertEquals(1, f.establishCalls)
        f.controller.stop()
        advanceUntilIdle()
        f.finalizeStops()
        assertEquals(VpnState.STOPPED, f.state)
    }

    @Test
    fun `stop during a restart's cleanup delay ends STOPPED`() = session { f ->
        startRunning(f)
        f.controller.restart()
        advanceTimeBy(500)
        f.controller.stop()
        advanceUntilIdle()
        f.finalizeStops()
        assertEquals(VpnState.STOPPED, f.state)
    }

    @Test
    fun `a stop superseded by a new start leaves the new session alone`() = session { f ->
        startRunning(f)
        f.controller.stop()
        f.controller.start()
        advanceUntilIdle()
        f.finalizeStops()

        assertEquals(VpnState.RUNNING, f.state)
        assertFalse("stopSelf" in f.events)
        assertFalse("fullyStopped" in f.events)
        assertEquals(listOf(true, false, true), f.vpnEnabledWrites)
    }

    @Test
    fun `a superseded stop does not stop the new session's engine`() = session { f ->
        startRunning(f)
        f.controller.stop()
        f.controller.start()
        advanceUntilIdle()
        val lastEngineStop = f.events.lastIndexOf("engineStop")
        val newTunnel = f.events.indexOfFirst { it.startsWith("startTunnel") }
        assertTrue("engine stopped at $lastEngineStop after the new tunnel at $newTunnel", lastEngineStop < newTunnel)
    }

    @Test
    fun `a stop that reaches the engine before the start's tunnel still stops it`() = session { f ->
        f.startTunnelGate = CompletableDeferred()
        f.controller.start()
        advanceUntilIdle()
        assertEquals(VpnState.RUNNING, f.state)
        f.controller.stop()
        runCurrent()
        f.startTunnelGate!!.complete(Unit)
        advanceUntilIdle()
        assertFalse("the engine kept the stopped session's tunnel", f.engineRunning)
    }

    @Test
    fun `the engine start learns that a stop superseded its session`() = session { f ->
        f.startTunnelGate = CompletableDeferred()
        f.controller.start()
        advanceUntilIdle()
        assertTrue(f.startTunnelIsCurrent!!())
        f.controller.stop()
        assertFalse(f.startTunnelIsCurrent!!())
        f.startTunnelGate!!.complete(Unit)
        advanceUntilIdle()
    }

    @Test
    fun `a stop during the start's vpnEnabled write still leaves it false`() = session { f ->
        f.vpnEnabledGate = CompletableDeferred()
        f.controller.start()
        advanceUntilIdle()
        f.controller.stop()
        advanceUntilIdle()
        f.vpnEnabledGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(listOf(true, false), f.vpnEnabledWrites)
    }

    @Test
    fun `a network-switch teardown after a stop leaves the stop to finish`() = session { f ->
        startRunning(f)
        f.controller.stop()
        f.controller.tearDownForRestart()
        advanceUntilIdle()
        assertTrue("stopSelf" in f.events)
        f.finalizeStops()
        assertEquals(VpnState.STOPPED, f.state)
    }

    @Test
    fun `a revoke right after establishing stops the session and marks revoked`() = session { f ->
        startRunning(f)
        f.elapsed += 2_000
        assertTrue(f.controller.onRevoke())
        assertEquals(VpnState.STOPPED, f.state)
        advanceUntilIdle()
        assertEquals("revoked-notice", f.events.first())
        assertTrue("stopForeground(remove=true)" in f.events)
        assertFalse("stopped-notice" in f.events)
        assertEquals(listOf(true, false), f.vpnEnabledWrites)
    }

    @Test
    fun `a later revoke stops quietly with the revoked notice`() = session { f ->
        startRunning(f)
        f.elapsed += 10_000
        assertTrue(f.controller.onRevoke())
        assertEquals(VpnState.STOPPED, f.state)
        advanceUntilIdle()
        assertEquals("revoked-notice", f.events.first())
        assertTrue("stopForeground(remove=true)" in f.events)
        assertFalse("stopped-notice" in f.events)
        assertEquals(listOf(true, false), f.vpnEnabledWrites)
    }

    @Test
    fun `a revoke while establish is in flight closes the tunnel it returns`() = session { f ->
        f.onEstablish = { f.controller.onRevoke() }
        f.controller.start()
        advanceUntilIdle()
        assertEquals(VpnState.STOPPED, f.state)
        verify { f.tunnels.single().close() }
        assertFalse(f.events.any { it.startsWith("startTunnel") })
    }

    @Test
    fun `a start right after a revoke survives the revoke's teardown`() = session { f ->
        startRunning(f)
        f.destroyOnStopSelf = true
        f.controller.onRevoke()
        f.controller.start()
        advanceUntilIdle()
        assertEquals(VpnState.RUNNING, f.state)
        assertFalse("stopSelf" in f.events)
    }

    @Test
    fun `destroy while RUNNING marks STOPPED, closes the tunnel and cancels pending work`() = session { f ->
        startRunning(f)
        val tun = f.tunnels.single()
        f.controller.onDestroy()
        assertEquals(VpnState.STOPPED, f.state)
        assertTrue(f.status.lastStoppedTimestamp > 0)
        assertEquals(0L, f.status.startTimestamp)
        verify { tun.close() }
        assertEquals(listOf("netWatch-", "periodic-"), f.events)

        f.controller.start()
        advanceUntilIdle()
        assertEquals(VpnState.STARTING, f.state)
        assertEquals(1, f.establishCalls)
    }

    @Test
    fun `destroy while STOPPING leaves the state for the stop finalizer`() = session { f ->
        startRunning(f)
        f.controller.stop()
        f.controller.onDestroy()
        assertEquals(VpnState.STOPPING, f.state)
        assertEquals(0L, f.status.lastStoppedTimestamp)
    }
}
