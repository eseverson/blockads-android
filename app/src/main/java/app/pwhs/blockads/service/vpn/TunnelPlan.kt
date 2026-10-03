package app.pwhs.blockads.service.vpn

import app.pwhs.blockads.utils.WgConfigIssue

/** An address or route prefix as passed to `VpnService.Builder`. */
data class Cidr(val address: String, val prefix: Int)

/** A route entry; [excluded] entries go through `excludeRoute` (API 33+). */
data class TunnelRoute(val cidr: Cidr, val excluded: Boolean = false)

/** Everything [VpnTunnelBuilder] feeds into `VpnService.Builder`, in call order. */
data class TunnelPlan(
    val session: String,
    val mtu: Int,
    val addresses: List<Cidr>,
    val routes: List<TunnelRoute>,
    val dnsServers: List<String>,
    val disallowedApps: List<String>,
    val allowBypass: Boolean,
    val resolvedWgConfigJson: String,
    val isWireGuard: Boolean,
)

/** WireGuard mode cannot connect as configured; connecting anyway would send traffic outside the tunnel. */
class WireGuardConfigException(val issue: WgConfigIssue) : IllegalStateException("unusable WireGuard config: $issue")

/** Inputs to [TunnelPlanner.plan]: a prefs snapshot plus the platform facts it depends on. */
data class TunnelPlanInput(
    val routingMode: String,
    val wgConfigJson: String?,
    val excludeLan: Boolean,
    val allowAppBypass: Boolean,
    val ownPackage: String,
    val whitelistedApps: Set<String>,
    val sdkInt: Int,
)
