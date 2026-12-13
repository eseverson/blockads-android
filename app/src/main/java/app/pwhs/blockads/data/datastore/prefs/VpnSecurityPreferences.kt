package app.pwhs.blockads.data.datastore.prefs

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.MutablePreferences
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.runBlocking

class VpnSecurityPreferences(private val dataStore: DataStore<Preferences>) {

    companion object {
        val KEY_VPN_ENABLED = booleanPreferencesKey("vpn_enabled")
        val KEY_AUTO_RECONNECT = booleanPreferencesKey("auto_reconnect")
        val KEY_ONBOARDING_COMPLETED = booleanPreferencesKey("onboarding_completed")
        val KEY_WHITELISTED_APPS = stringSetPreferencesKey("whitelisted_apps")
        val KEY_ACTIVE_PROFILE_ID = longPreferencesKey("active_profile_id")
        val KEY_RECORD_DNS_LOGS = booleanPreferencesKey("record_dns_logs")
        val KEY_FIREWALL_ENABLED = booleanPreferencesKey("firewall_enabled")
        val KEY_HTTPS_FILTERING_ENABLED = booleanPreferencesKey("https_filtering_enabled")
        val KEY_FILTER_HTTP3 = booleanPreferencesKey("filter_http3")
        val KEY_SELECTED_BROWSERS = stringSetPreferencesKey("selected_browsers")
        val KEY_HIDE_FROM_RECENTS = booleanPreferencesKey("hide_from_recents")
        val KEY_TRUSTED_SSIDS = stringSetPreferencesKey("trusted_ssids")
        val KEY_PAUSE_ON_TRUSTED = booleanPreferencesKey("pause_on_trusted")
        val KEY_USE_SYSTEM_DNS_ON_TRUSTED = booleanPreferencesKey("use_system_dns_on_trusted")
        val KEY_PAUSED_BY_TRUSTED = booleanPreferencesKey("paused_by_trusted")
        val KEY_PAUSED_TRUSTED_SSID = stringPreferencesKey("paused_trusted_ssid")
        val KEY_VPN_REVOKED_BY_ANOTHER_APP = booleanPreferencesKey("vpn_revoked_by_another_app")
        val KEY_PREFERRED_IP_TYPE = stringPreferencesKey("preferred_ip_type")

        const val PREFERRED_IP_AUTO = "auto"
        const val PREFERRED_IP_IPV4 = "ipv4"
        const val PREFERRED_IP_IPV6 = "ipv6"

        fun reset(prefs: MutablePreferences) {
            prefs.remove(KEY_AUTO_RECONNECT)
            prefs.remove(KEY_WHITELISTED_APPS)
            prefs.remove(KEY_RECORD_DNS_LOGS)
            prefs.remove(KEY_FIREWALL_ENABLED)
            prefs.remove(KEY_HTTPS_FILTERING_ENABLED)
            prefs.remove(KEY_FILTER_HTTP3)
            prefs.remove(KEY_SELECTED_BROWSERS)
            prefs.remove(KEY_HIDE_FROM_RECENTS)
            prefs.remove(KEY_TRUSTED_SSIDS)
            prefs.remove(KEY_PAUSE_ON_TRUSTED)
            prefs.remove(KEY_USE_SYSTEM_DNS_ON_TRUSTED)
            prefs.remove(KEY_PAUSED_BY_TRUSTED)
            prefs.remove(KEY_PAUSED_TRUSTED_SSID)
            prefs.remove(KEY_PREFERRED_IP_TYPE)
        }
    }

    val vpnRevokedByAnotherApp: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_VPN_REVOKED_BY_ANOTHER_APP] ?: false
    }

    val vpnEnabled: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_VPN_ENABLED] ?: false
    }

    val autoReconnect: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_AUTO_RECONNECT] ?: true
    }


    val onboardingCompleted: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_ONBOARDING_COMPLETED] ?: false
    }

    val whitelistedApps: Flow<Set<String>> = dataStore.data.map { prefs ->
        prefs[KEY_WHITELISTED_APPS] ?: emptySet()
    }

    val activeProfileId: Flow<Long> = dataStore.data.map { prefs ->
        prefs[KEY_ACTIVE_PROFILE_ID] ?: -1L
    }

    val recordDnsLogs: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_RECORD_DNS_LOGS] ?: true
    }

    val firewallEnabled: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_FIREWALL_ENABLED] ?: false
    }

    val httpsFilteringEnabled: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_HTTPS_FILTERING_ENABLED] ?: false
    }

    val filterHttp3: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_FILTER_HTTP3] ?: true
    }

    val hideFromRecents: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_HIDE_FROM_RECENTS] ?: false
    }

    val trustedSsids: Flow<Set<String>> = dataStore.data.map { prefs ->
        prefs[KEY_TRUSTED_SSIDS] ?: emptySet()
    }

    val pauseOnTrustedEnabled: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_PAUSE_ON_TRUSTED] ?: false
    }

    val pausedByTrusted: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_PAUSED_BY_TRUSTED] ?: false
    }

    val pausedTrustedSsid: Flow<String> = dataStore.data.map { prefs ->
        prefs[KEY_PAUSED_TRUSTED_SSID] ?: ""
    }

    val useSystemDnsOnTrustedEnabled: Flow<Boolean> = dataStore.data.map { prefs ->
        prefs[KEY_USE_SYSTEM_DNS_ON_TRUSTED] ?: false
    }

    suspend fun setVpnEnabled(enabled: Boolean) {
        dataStore.edit { prefs -> prefs[KEY_VPN_ENABLED] = enabled }
    }

    suspend fun setAutoReconnect(enabled: Boolean) {
        dataStore.edit { prefs -> prefs[KEY_AUTO_RECONNECT] = enabled }
    }


    suspend fun setOnboardingCompleted(completed: Boolean) {
        dataStore.edit { prefs -> prefs[KEY_ONBOARDING_COMPLETED] = completed }
    }

    suspend fun setWhitelistedApps(apps: Set<String>) {
        dataStore.edit { prefs -> prefs[KEY_WHITELISTED_APPS] = apps }
    }

    suspend fun toggleWhitelistedApp(packageName: String) {
        dataStore.edit { prefs ->
            val current = prefs[KEY_WHITELISTED_APPS] ?: emptySet()
            prefs[KEY_WHITELISTED_APPS] = if (packageName in current) {
                current - packageName
            } else {
                current + packageName
            }
        }
    }

    suspend fun getWhitelistedAppsSnapshot(): Set<String> = whitelistedApps.first()

    suspend fun setActiveProfileId(id: Long) {
        dataStore.edit { prefs -> prefs[KEY_ACTIVE_PROFILE_ID] = id }
    }

    suspend fun setRecordDnsLogs(enabled: Boolean) {
        dataStore.edit { prefs -> prefs[KEY_RECORD_DNS_LOGS] = enabled }
    }

    suspend fun setFirewallEnabled(enabled: Boolean) {
        dataStore.edit { prefs -> prefs[KEY_FIREWALL_ENABLED] = enabled }
    }

    suspend fun setHttpsFilteringEnabled(enabled: Boolean) {
        dataStore.edit { prefs -> prefs[KEY_HTTPS_FILTERING_ENABLED] = enabled }
    }

    suspend fun getHttpsFilteringEnabledSnapshot(): Boolean =
        dataStore.data.first()[KEY_HTTPS_FILTERING_ENABLED] ?: false

    suspend fun setFilterHttp3(enabled: Boolean) {
        dataStore.edit { prefs -> prefs[KEY_FILTER_HTTP3] = enabled }
    }

    suspend fun getFilterHttp3Snapshot(): Boolean =
        dataStore.data.first()[KEY_FILTER_HTTP3] ?: true

    suspend fun setSelectedBrowsers(packages: Set<String>) {
        dataStore.edit { prefs -> prefs[KEY_SELECTED_BROWSERS] = packages }
    }

    fun getSelectedBrowsersSnapshot(): Set<String> = getSelectedBrowsersOrNullSnapshot() ?: emptySet()

    fun getSelectedBrowsersOrNullSnapshot(): Set<String>? {
        return try {
            runBlocking {
                dataStore.data.first()[KEY_SELECTED_BROWSERS]
            }
        } catch (_: Exception) {
            null
        }
    }

    suspend fun setHideFromRecents(enabled: Boolean) {
        dataStore.edit { prefs -> prefs[KEY_HIDE_FROM_RECENTS] = enabled }
    }

    suspend fun setTrustedSsids(ssids: Set<String>) {
        dataStore.edit { it[KEY_TRUSTED_SSIDS] = ssids }
    }

    suspend fun toggleTrustedSsid(ssid: String) {
        dataStore.edit { prefs ->
            val current = prefs[KEY_TRUSTED_SSIDS] ?: emptySet()
            prefs[KEY_TRUSTED_SSIDS] = if (ssid in current) current - ssid else current + ssid
        }
    }

    suspend fun setPauseOnTrustedEnabled(enabled: Boolean) {
        dataStore.edit { it[KEY_PAUSE_ON_TRUSTED] = enabled }
    }

    suspend fun setUseSystemDnsOnTrustedEnabled(enabled: Boolean) {
        dataStore.edit { it[KEY_USE_SYSTEM_DNS_ON_TRUSTED] = enabled }
    }

    suspend fun getUseSystemDnsOnTrustedEnabledSnapshot(): Boolean =
        dataStore.data.map { it[KEY_USE_SYSTEM_DNS_ON_TRUSTED] ?: false }.first()

    suspend fun getTrustedSsidsSnapshot(): Set<String> =
        dataStore.data.map { it[KEY_TRUSTED_SSIDS] ?: emptySet() }.first()

    suspend fun getPauseOnTrustedEnabledSnapshot(): Boolean =
        dataStore.data.map { it[KEY_PAUSE_ON_TRUSTED] ?: false }.first()

    suspend fun setPausedByTrusted(value: Boolean, ssid: String = "") {
        dataStore.edit {
            it[KEY_PAUSED_BY_TRUSTED] = value
            it[KEY_PAUSED_TRUSTED_SSID] = if (value) ssid else ""
        }
    }

    suspend fun getPausedByTrustedSnapshot(): Boolean =
        dataStore.data.map { it[KEY_PAUSED_BY_TRUSTED] ?: false }.first()

    suspend fun setVpnRevokedByAnotherApp(value: Boolean) {
        dataStore.edit { prefs ->
            prefs[KEY_VPN_REVOKED_BY_ANOTHER_APP] = value
        }
    }

    val preferredIPType: Flow<String> = dataStore.data.map { prefs ->
        prefs[KEY_PREFERRED_IP_TYPE] ?: PREFERRED_IP_AUTO
    }

    suspend fun getPreferredIPTypeSnapshot(): String = preferredIPType.first()

    suspend fun setPreferredIPType(type: String) {
        dataStore.edit { prefs ->
            prefs[KEY_PREFERRED_IP_TYPE] = type
        }
    }

    suspend fun reset() {
        dataStore.edit { reset(it) }
    }
}
