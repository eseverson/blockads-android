package app.pwhs.blockads.service

import org.junit.Assert.assertEquals
import org.junit.Test

class DefaultNetworkTrackerTest {

    private val events = mutableListOf<String>()
    private val tracker = DefaultNetworkTracker<String>(
        onAvailable = { events += "available $it" },
        onLost = { events += "lost" },
    )

    @Test
    fun `validated default is reported once however often its capabilities change`() {
        // Capability callbacks fire on every signal-strength change; each must not restart the tunnel.
        tracker.update("wifi", validated = true)
        tracker.update("wifi", validated = true)
        assertEquals(listOf("available wifi"), events)
    }

    @Test
    fun `default is not reported until it validates`() {
        tracker.update("wifi", validated = false)
        assertEquals(emptyList<String>(), events)
        tracker.update("wifi", validated = true)
        assertEquals(listOf("available wifi"), events)
    }

    @Test
    fun `default moving to another validated network reports the new one without a loss`() {
        tracker.update("wifi", validated = true)
        tracker.update("cell", validated = true)
        assertEquals(listOf("available wifi", "available cell"), events)
    }

    @Test
    fun `losing the reported default reports a loss`() {
        tracker.update("wifi", validated = true)
        tracker.lost("wifi")
        assertEquals(listOf("available wifi", "lost"), events)
    }

    @Test
    fun `losing a network that is no longer the default is ignored`() {
        tracker.update("wifi", validated = true)
        tracker.update("cell", validated = true)
        tracker.lost("wifi")
        assertEquals(listOf("available wifi", "available cell"), events)
    }

    @Test
    fun `default losing validation is a loss and revalidating reports it again`() {
        tracker.update("wifi", validated = true)
        tracker.update("wifi", validated = false)
        tracker.update("wifi", validated = true)
        assertEquals(listOf("available wifi", "lost", "available wifi"), events)
    }

    @Test
    fun `default moving to an unvalidated network is a loss`() {
        tracker.update("wifi", validated = true)
        tracker.update("captive", validated = false)
        tracker.lost("wifi")
        assertEquals(listOf("available wifi", "lost"), events)
    }

    @Test
    fun `reset forgets the reported default so a restarted monitor reports it again`() {
        tracker.update("wifi", validated = true)
        tracker.reset()
        tracker.update("wifi", validated = true)
        assertEquals(listOf("available wifi", "available wifi"), events)
    }
}
