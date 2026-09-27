package app.pwhs.blockads.ui.browser

import android.os.Looper
import app.pwhs.blockads.ui.browser.picker.ElementPickerBridge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf

@RunWith(RobolectricTestRunner::class)
class ElementPickerBridgeTest {

    private val picked = mutableListOf<String>()
    private var dismissed = 0
    private var active = true
    private val bridge = ElementPickerBridge(
        isPickerActive = { active },
        onRulePicked = { picked += it },
        onDismissed = { dismissed++ },
    )

    @Test
    fun `callbacks are posted to the main thread`() {
        val worker = Thread {
            bridge.onPickerCompleted(".ad", "news.test")
            bridge.onPickerCompleted("#banner")
            bridge.onPickerDismissed()
        }
        worker.start()
        worker.join()
        assertTrue(picked.isEmpty())

        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(listOf(".ad", "#banner"), picked)
        assertEquals(1, dismissed)
    }

    @Test
    fun `calls are dropped while the picker is closed`() {
        active = false
        bridge.onPickerCompleted("body", "victim.test")
        bridge.onPickerCompleted("body")
        bridge.onPickerDismissed()

        shadowOf(Looper.getMainLooper()).idle()
        assertTrue(picked.isEmpty())
        assertEquals(0, dismissed)
    }
}
