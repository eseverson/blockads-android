package app.pwhs.blockads.service.vpn

/**
 * Decides when a WireGuard tunnel with a persistent keepalive has gone quiet. With keepalive on, a live tunnel
 * re-handshakes at least every two minutes, so a handshake older than [staleAfterSec] means packets aren't
 * getting through. All times are wall-clock seconds: the monotonic clock stops while the phone sleeps.
 */
class WireGuardLivenessPolicy(
    private val staleAfterSec: Long = 200,
    private val rekeyAfterSec: Long = 120,
    private val initialRestartBackoffSec: Long = 300,
    private val maxRestartBackoffSec: Long = 3600,
) {
    enum class Action { NONE, BUMP, RESTART }

    private var consecutiveStale = 0
    private var restartBackoffSec = initialRestartBackoffSec
    private var nextRestartAllowedAt = 0L

    /**
     * [lastHandshakeSec] is 0 before the first handshake and negative without a WireGuard adapter.
     * A stale probe first bumps; a second stale probe in a row restarts, at most once per backoff window.
     */
    fun onProbe(nowSec: Long, lastHandshakeSec: Long, sessionStartSec: Long): Action {
        if (lastHandshakeSec < 0) {
            consecutiveStale = 0
            return Action.NONE
        }
        val since = if (lastHandshakeSec == 0L) sessionStartSec else lastHandshakeSec
        if (nowSec - since <= staleAfterSec) {
            consecutiveStale = 0
            if (lastHandshakeSec > 0) restartBackoffSec = initialRestartBackoffSec
            return Action.NONE
        }
        consecutiveStale++
        if (consecutiveStale == 1 || nowSec < nextRestartAllowedAt) return Action.BUMP
        consecutiveStale = 0
        nextRestartAllowedAt = nowSec + restartBackoffSec
        restartBackoffSec = (restartBackoffSec * 2).coerceAtMost(maxRestartBackoffSec)
        return Action.RESTART
    }

    /** On wake, start a new handshake if the keys may have expired server-side while the phone slept. */
    fun shouldForceHandshake(nowSec: Long, lastHandshakeSec: Long): Boolean =
        lastHandshakeSec <= 0 || nowSec - lastHandshakeSec > rekeyAfterSec
}
