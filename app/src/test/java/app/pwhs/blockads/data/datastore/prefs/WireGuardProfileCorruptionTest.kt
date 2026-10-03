package app.pwhs.blockads.data.datastore.prefs

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import app.pwhs.blockads.data.entities.WireGuardConfig
import app.pwhs.blockads.data.entities.WireGuardInterface
import app.pwhs.blockads.data.entities.WireGuardPeer
import app.pwhs.blockads.data.entities.WireGuardProfile
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class WireGuardProfileCorruptionTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun newStore(): DataStore<Preferences> {
        val file = File(tempFolder.newFolder(), "wireguard.preferences_pb")
        return PreferenceDataStoreFactory.create { file }
    }

    private fun profile(id: String, key: String) = WireGuardProfile(
        id = id,
        name = id,
        config = WireGuardConfig(
            interfaceConfig = WireGuardInterface(privateKey = key, address = listOf("10.0.0.2/32")),
            peers = listOf(
                WireGuardPeer(publicKey = "pub-$id", endpoint = "vpn.example:51820", allowedIPs = listOf("0.0.0.0/0")),
            ),
        ),
    )

    private suspend fun storeWithCorruptList(): Pair<DataStore<Preferences>, String> {
        val store = newStore()
        val prefs = WireGuardPreferences(newStore(), store)
        prefs.addOrUpdateWgProfile(profile("home", "home-private-key"), makeActive = true)
        // A field type change, as a schema migration or partial write could produce.
        store.edit { p ->
            p[WireGuardPreferences.KEY_WG_PROFILES_JSON] =
                p[WireGuardPreferences.KEY_WG_PROFILES_JSON]!!.replace("\"peers\":[", "\"peers\":{\"x\":[") + "}"
        }
        return store to store.data.first()[WireGuardPreferences.KEY_WG_PROFILES_JSON]!!
    }

    @Test
    fun `saving a profile never destroys stored profiles that fail to parse`() = runTest {
        val (store, _) = storeWithCorruptList()

        val prefs = WireGuardPreferences(newStore(), store)
        runCatching { prefs.addOrUpdateWgProfile(profile("work", "work-private-key")) }

        val survivors = store.data.first().asMap().values.map { it.toString() }
        assertTrue(
            "home profile key was overwritten; stored values: $survivors",
            survivors.any { "home-private-key" in it },
        )
    }

    @Test
    fun `an unparseable list is moved to the quarantine key before the save`() = runTest {
        val (store, corrupt) = storeWithCorruptList()
        val prefs = WireGuardPreferences(newStore(), store)

        prefs.addOrUpdateWgProfile(profile("work", "work-private-key"))

        assertEquals(corrupt, store.data.first()[WireGuardPreferences.KEY_WG_PROFILES_QUARANTINE])
        assertEquals(listOf("work"), prefs.getWgProfilesSnapshot().map { it.id })
    }

    @Test
    fun `quarantining keeps whatever was already quarantined`() = runTest {
        val (store, corrupt) = storeWithCorruptList()
        store.edit { it[WireGuardPreferences.KEY_WG_PROFILES_QUARANTINE] = "earlier-corrupt-list" }

        WireGuardPreferences(newStore(), store).removeWgProfile("home")

        val quarantine = store.data.first()[WireGuardPreferences.KEY_WG_PROFILES_QUARANTINE]!!
        assertTrue(quarantine, "earlier-corrupt-list" in quarantine)
        assertTrue(quarantine, corrupt in quarantine)
    }

    @Test
    fun `renaming over an unparseable list quarantines it too`() = runTest {
        val (store, corrupt) = storeWithCorruptList()

        WireGuardPreferences(newStore(), store).renameWgProfile("home", "Home")

        assertEquals(corrupt, store.data.first()[WireGuardPreferences.KEY_WG_PROFILES_QUARANTINE])
    }

    @Test
    fun `an active profile lost to corruption is not replaced by another profile`() = runTest {
        val (store, _) = storeWithCorruptList()
        val prefs = WireGuardPreferences(newStore(), store)

        prefs.addOrUpdateWgProfile(profile("work", "work-private-key"))

        assertEquals("home", prefs.wgActiveProfileId.first())
        assertNull(prefs.getActiveWgProfileSnapshot())
        assertNull(prefs.getWgConfigJsonSnapshot())
    }

    @Test
    fun `saving over an unparseable legacy config quarantines it`() = runTest {
        val store = newStore()
        store.edit { it[WireGuardPreferences.KEY_WG_CONFIG_JSON] = "{\"privateKey\":\"legacy-private-key\"" }

        WireGuardPreferences(newStore(), store).addOrUpdateWgProfile(profile("work", "work-private-key"))

        val quarantine = store.data.first()[WireGuardPreferences.KEY_WG_PROFILES_QUARANTINE].orEmpty()
        assertTrue(quarantine, "legacy-private-key" in quarantine)
    }

    @Test
    fun `migration quarantines an unparseable legacy config instead of dropping it`() = runTest {
        val store = newStore()
        store.edit { it[WireGuardPreferences.KEY_WG_CONFIG_JSON] = "{\"privateKey\":\"legacy-private-key\"" }

        WireGuardPreferences(newStore(), store).migrateLegacyWgConfigIfNeeded()

        val quarantine = store.data.first()[WireGuardPreferences.KEY_WG_PROFILES_QUARANTINE].orEmpty()
        assertTrue(quarantine, "legacy-private-key" in quarantine)
    }
}
