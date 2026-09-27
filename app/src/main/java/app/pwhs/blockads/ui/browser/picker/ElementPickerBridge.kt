package app.pwhs.blockads.ui.browser.picker

import android.os.Handler
import android.os.Looper
import android.webkit.JavascriptInterface

/**
 * JavascriptInterface bridge exposed as "blockadsPickerProxy" to the element picker JS.
 * All callbacks are posted to the main thread before invoking Compose lambdas.
 *
 * Every page (and frame) can reach this object, so calls are dropped unless the user has the
 * picker open, and the page-supplied domain is ignored: the caller resolves it from the WebView.
 */
class ElementPickerBridge(
    private val isPickerActive: () -> Boolean,
    private val onRulePicked: (cssSelector: String) -> Unit,
    private val onDismissed: () -> Unit,
) {
    private val mainHandler = Handler(Looper.getMainLooper())

    @JavascriptInterface
    fun onPickerCompleted(cssSelector: String, @Suppress("UNUSED_PARAMETER") domain: String) {
        onPickerCompleted(cssSelector)
    }

    @JavascriptInterface
    fun onPickerCompleted(cssSelector: String) {
        mainHandler.post { if (isPickerActive()) onRulePicked(cssSelector) }
    }

    @JavascriptInterface
    fun onPickerDismissed() {
        mainHandler.post { if (isPickerActive()) onDismissed() }
    }
}
