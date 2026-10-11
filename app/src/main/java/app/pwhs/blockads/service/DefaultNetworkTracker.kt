package app.pwhs.blockads.service

/**
 * Turns default-network callbacks into one available/lost signal per validated default network.
 * Kept free of Android types so it can be unit tested.
 */
internal class DefaultNetworkTracker<N : Any>(
    private val onAvailable: (N) -> Unit,
    private val onLost: () -> Unit
) {
    private var reported: N? = null

    fun update(network: N, validated: Boolean) {
        if (validated) {
            if (network != reported) {
                reported = network
                onAvailable(network)
            }
        } else if (reported != null) {
            // The default moved to, or became, a network that can't reach the internet.
            reported = null
            onLost()
        }
    }

    fun lost(network: N) {
        if (network == reported) {
            reported = null
            onLost()
        }
    }

    fun reset() {
        reported = null
    }
}
