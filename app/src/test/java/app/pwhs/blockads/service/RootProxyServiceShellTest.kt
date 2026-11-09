package app.pwhs.blockads.service

import android.app.Application
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import androidx.test.core.app.ApplicationProvider
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.testing.WorkManagerTestInitHelper
import app.pwhs.blockads.data.dao.DnsLogDao
import app.pwhs.blockads.data.dao.FirewallRuleDao
import app.pwhs.blockads.data.datastore.AppPreferences
import app.pwhs.blockads.data.entities.DnsProtocol
import app.pwhs.blockads.data.repository.FilterListRepository
import app.pwhs.blockads.testutil.FakeRootShell
import app.pwhs.blockads.testutil.FakeRootShell.FakeResult
import app.pwhs.blockads.testutil.ServiceStateHack
import app.pwhs.blockads.testutil.ShadowGoSeq
import app.pwhs.blockads.testutil.awaitTrue
import app.pwhs.blockads.utils.LibsuRootShell
import app.pwhs.blockads.worker.RootProxyResumeWorker
import com.topjohnwu.superuser.Shell
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import io.mockk.verify
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.flowOf
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.dsl.module
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ServiceController
import org.robolectric.annotation.Config
import tunnel.Engine
import tunnel.Tunnel
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** RootProxyService end to end over [FakeRootShell] and a mocked Go engine. */
@RunWith(RobolectricTestRunner::class)
@Config(shadows = [ShadowGoSeq::class], instrumentedPackages = ["go", "tunnel"])
class RootProxyServiceShellTest {

    private val app: Application = ApplicationProvider.getApplicationContext()
    private val engine: Engine = mockk(relaxed = true)
    private val shell = FakeRootShell(respond = { cmd ->
        if (cmd.startsWith("iptables -t nat -L OUTPUT")) FakeResult(out = listOf("BLOCKADS_DNS")) else FakeResult()
    })
    private var whitelist = emptySet<String>()
    private val prefs: AppPreferences = mockk(relaxed = true) {
        every { recordDnsLogs } returns emptyFlow()
        every { dnsProtocol } returns flowOf(DnsProtocol.PLAIN)
        every { upstreamDns } returns flowOf("1.1.1.1")
        every { fallbackDns } returns flowOf("9.9.9.9")
        every { dohUrl } returns flowOf("")
        every { odohRelayUrl } returns flowOf("")
        every { safeSearchEnabled } returns flowOf(false)
        every { youtubeRestrictedMode } returns flowOf(false)
        every { dnsResponseType } returns flowOf("NXDOMAIN")
        every { firewallEnabled } returns flowOf(false)
        coEvery { getWhitelistedAppsSnapshot() } answers { whitelist }
    }
    private val filterRepo: FilterListRepository = mockk(relaxed = true) {
        coEvery { loadAllEnabledFilters() } returns Result.success(10)
    }
    private lateinit var controller: ServiceController<RootProxyService>

    @Before
    fun setUp() {
        startKoin {
            modules(module {
                single { prefs }
                single { filterRepo }
                single<DnsLogDao> { mockk(relaxed = true) }
                single<FirewallRuleDao> { mockk(relaxed = true) }
            })
        }
        mockkStatic(Tunnel::class)
        every { Tunnel.newEngine() } returns engine
        // AppNameResolver's /proc/net snapshotter still calls libsu directly.
        mockkStatic(Shell::class)
        every { Shell.cmd(*anyVararg()) } returns mockk { every { exec() } returns mockk(relaxed = true) }
        IptablesManager.shell = shell
        WorkManagerTestInitHelper.initializeTestWorkManager(app)
        controller = Robolectric.buildService(RootProxyService::class.java).create()
    }

    @After
    fun tearDown() {
        controller.destroy()
        IptablesManager.shell = LibsuRootShell
        ServiceStateHack.reset()
        stopKoin()
        unmockkAll()
    }

    private fun command(action: String) {
        controller.withIntent(Intent(app, RootProxyService::class.java).setAction(action)).startCommand(0, 1)
    }

    private val uid get() = app.applicationInfo.uid

    private fun startRunning() {
        command(RootProxyService.ACTION_START)
        // The service flips to RUNNING a moment before it records the start time, on another thread.
        awaitTrue(message = "RUNNING") { RootProxyService.isRunning && RootProxyService.startTimestamp > 0 }
    }

    @Test
    fun `start brings up the engine on 15353 and installs the redirect`() {
        startRunning()
        verify { engine.startStandalone(15353L) }
        assertTrue(shell.commands.containsAll(IptablesManager.buildIpv4Commands(uid, true, emptyList())))
        assertTrue(RootProxyService.startTimestamp > 0)
    }

    @Test
    fun `whitelisted apps are exempted by uid and unknown packages skipped`() {
        shadowOf(app.packageManager).installPackage(PackageInfo().apply {
            packageName = "com.bank"
            applicationInfo = ApplicationInfo().apply { packageName = "com.bank"; uid = 10444 }
        })
        whitelist = setOf("com.bank", "not.installed")
        startRunning()
        assertTrue(shell.commands.containsAll(IptablesManager.buildIpv4Commands(uid, true, listOf(10444))))
    }

    @Test
    fun `stop tears the rules down and stops the engine`() {
        startRunning()
        command(RootProxyService.ACTION_STOP)
        assertEquals(VpnState.STOPPED, RootProxyService.state.value)
        assertEquals(IptablesManager.teardownCommands(), shell.batches.last())
        verify { engine.stop() }
        assertEquals(0L, RootProxyService.startTimestamp)
        assertTrue(shadowOf(controller.get()).isStoppedBySelf)
    }

    @Test
    fun `restart keeps the uptime`() {
        startRunning()
        val startedAt = RootProxyService.startTimestamp
        command(RootProxyService.ACTION_RESTART)
        assertEquals(VpnState.RESTARTING, RootProxyService.state.value)
        awaitTrue(message = "RUNNING again") { RootProxyService.isRunning }
        assertEquals(startedAt, RootProxyService.startTimestamp)
    }

    @Test
    fun `a startup exception tears the rules down and stops the service`() {
        every { prefs.dnsProtocol } throws IllegalStateException("prefs")
        command(RootProxyService.ACTION_START)
        awaitTrue(message = "stopSelf") { shadowOf(controller.get()).isStoppedBySelf }
        assertEquals(IptablesManager.teardownCommands(), shell.batches.last())
    }

    @Test
    fun `a manual start after a pause cancels the pending resume`() {
        startRunning()
        command(RootProxyService.ACTION_PAUSE_1H)
        assertEquals(1, resumeWork().size)
        startRunning()
        awaitTrue(message = "resume cancelled") { resumeWork().all { it.state == WorkInfo.State.CANCELLED } }
    }

    private fun resumeWork() = WorkManager.getInstance(app).getWorkInfosForUniqueWork(RootProxyResumeWorker.WORK_NAME).get()

    @Test
    fun `stop during STARTING ends STOPPED`() {
        val gate = CompletableDeferred<Unit>()
        coEvery { filterRepo.loadWhitelist() } coAnswers { gate.await() }
        command(RootProxyService.ACTION_START)
        command(RootProxyService.ACTION_STOP)
        gate.complete(Unit)
        runCatching { awaitTrue(timeoutMs = 3_000) { RootProxyService.isRunning } }
        assertEquals(VpnState.STOPPED, RootProxyService.state.value)
    }

    @Test
    fun `a stop while the rules go in removes them once they land`() {
        val inSetup = CountDownLatch(1)
        val release = CountDownLatch(1)
        val respond = shell.respond
        shell.respond = { cmd ->
            if (cmd == "settings put global private_dns_mode off") {
                inSetup.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
            respond(cmd)
        }
        command(RootProxyService.ACTION_START)
        assertTrue(inSetup.await(5, TimeUnit.SECONDS))
        command(RootProxyService.ACTION_STOP)
        release.countDown()
        awaitTrue(message = "engine stopped again") { runCatching { verify(atLeast = 2) { engine.stop() } }.isSuccess }
        assertEquals(IptablesManager.teardownCommands(), shell.batches.last())
        assertEquals(VpnState.STOPPED, RootProxyService.state.value)
    }

    @Test
    fun `stop during a restart's cleanup delay ends STOPPED`() {
        startRunning()
        command(RootProxyService.ACTION_RESTART)
        command(RootProxyService.ACTION_STOP)
        runCatching { awaitTrue(timeoutMs = 3_000) { RootProxyService.isRunning } }
        assertEquals(VpnState.STOPPED, RootProxyService.state.value)
    }

    @Test
    fun `a stop during the start's vpnEnabled write still leaves it false`() {
        val writes = java.util.concurrent.CopyOnWriteArrayList<Boolean>()
        val inWrite = CountDownLatch(1)
        val release = CountDownLatch(1)
        coEvery { prefs.setVpnEnabled(any()) } answers {
            // A DataStore write in flight lands even if its caller is cancelled.
            if (firstArg()) {
                inWrite.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
            writes += firstArg<Boolean>()
        }
        command(RootProxyService.ACTION_START)
        assertTrue(inWrite.await(5, TimeUnit.SECONDS))
        command(RootProxyService.ACTION_STOP)
        // stopSelf leads to onDestroy, which cancels the service scope.
        controller.get().onDestroy()
        Thread.sleep(200)
        release.countDown()
        awaitTrue(message = "both writes") { writes.size == 2 }
        assertEquals(listOf(true, false), writes)
    }

    @Test
    fun `task removal does not leave a RUNNING state without rules`() {
        startRunning()
        val batches = shell.batches.size
        controller.get().onTaskRemoved(null)
        assertEquals("rules touched on task removal", batches, shell.batches.size)
        assertEquals(VpnState.RUNNING, RootProxyService.state.value)
    }
}
