package app.pwhs.blockads.utils

import android.content.res.Resources
import app.pwhs.blockads.R

fun WgConfigIssue.describe(res: Resources): String = when (this) {
    WgConfigIssue.NoAllowedIps -> res.getString(R.string.wireguard_issue_no_allowed_ips)
    is WgConfigIssue.MalformedAllowedIps ->
        res.getString(R.string.wireguard_issue_malformed_allowed_ips, entries.joinToString(", "))
    WgConfigIssue.NoUsableProfile -> res.getString(R.string.wireguard_issue_no_usable_profile)
    is WgConfigIssue.MalformedAddress ->
        res.getString(R.string.wireguard_issue_malformed_address, entries.joinToString(", "))
    is WgConfigIssue.EngineRejected -> res.getString(R.string.wireguard_issue_engine_rejected, reason)
}
