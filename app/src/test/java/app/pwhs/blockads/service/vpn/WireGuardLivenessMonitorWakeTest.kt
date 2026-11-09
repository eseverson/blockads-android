package app.pwhs.blockads.service.vpn

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import app.pwhs.blockads.data.entities.WireGuardConfig
import app.pwhs.blockads.data.entities.WireGuardInterface
import app.pwhs.blockads.data.entities.WireGuardPeer
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class WireGuardLivenessMonitorWakeTest {

    private val config = WireGuardConfig(
        WireGuardInterface(privateKey = "k", address = listOf("10.13.13.2/32")),
        listOf(WireGuardPeer(publicKey = "p", persistentKeepalive = 25)),
    ).toJson()

    @Test
    fun `a network change resets roamed endpoints, even right after a screen-on bump`() = runTest {
        val bumps = mutableListOf<Pair<Boolean, Boolean>>()
        val monitor = WireGuardLivenessMonitor(
            context = ApplicationProvider.getApplicationContext<Context>(),
            scope = backgroundScope,
            lastHandshakeSec = { 1_000L },
            bump = { force, reset -> bumps += force to reset; true },
            isNetworkAvailable = { true },
            onStalled = {},
            nowSec = { 1_010L },
            bumpDispatcher = UnconfinedTestDispatcher(testScheduler),
        )
        monitor.start(config)

        monitor.onWake("screen on")
        monitor.onWake("screen on")
        monitor.onWake("network change", resetEndpoints = true)
        monitor.stop()

        // forceHandshake stays off: the last handshake is 10 s old.
        assertEquals(listOf(false to false, false to true), bumps)
    }
}
