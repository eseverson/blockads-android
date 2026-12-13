package app.pwhs.blockads.ui.home

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.DataSaverOn
import androidx.compose.material.icons.filled.QueryStats
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.pwhs.blockads.R
import app.pwhs.blockads.data.datastore.AppPreferences
import app.pwhs.blockads.data.repository.FilterListRepository
import app.pwhs.blockads.ui.theme.AccentBlue
import app.pwhs.blockads.ui.theme.DangerRed
import app.pwhs.blockads.ui.theme.SecurityOrange
import app.pwhs.blockads.ui.logs.data.LogFilterStatus
import app.pwhs.blockads.ui.theme.TextSecondary
import app.pwhs.blockads.ui.event.UiEventEffect
import app.pwhs.blockads.ui.home.component.HomeAppBar
import app.pwhs.blockads.ui.home.component.HomeBlockRateCard
import app.pwhs.blockads.ui.home.component.HomeStatusHeader
import app.pwhs.blockads.ui.home.component.PowerButton
import app.pwhs.blockads.ui.home.component.PrivateDnsWarningCard
import app.pwhs.blockads.ui.home.component.RoutingModeBottomSheet
import app.pwhs.blockads.ui.home.component.StatCard
import app.pwhs.blockads.ui.home.component.VpnRevokedWarningCard
import app.pwhs.blockads.utils.AppConstants.AVG_AD_SIZE_KB
import app.pwhs.blockads.utils.VpnUtils
import app.pwhs.blockads.utils.formatCount
import app.pwhs.blockads.utils.formatDataSize
import app.pwhs.blockads.utils.formatTimeSince
import app.pwhs.blockads.utils.formatUptimeShort
import com.google.accompanist.drawablepainter.rememberDrawablePainter
import org.koin.androidx.compose.koinViewModel
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    modifier: Modifier = Modifier,
    onShowVpnConflictDialog: () -> Unit = {},
    onRequestVpnPermission: () -> Unit,
    viewModel: HomeViewModel = koinViewModel(),
    onNavigateToLogScreen: (LogFilterStatus) -> Unit = {},
    onNavigateToProxyVpn: () -> Unit = {},
) {
    val vpnEnabled by viewModel.vpnEnabled.collectAsStateWithLifecycle()
    val vpnConnecting by viewModel.vpnConnecting.collectAsStateWithLifecycle()
    val vpnStopping by viewModel.vpnStopping.collectAsStateWithLifecycle()
    val blockedCount by viewModel.blockedCount.collectAsStateWithLifecycle()
    val domainCount by viewModel.domainCount.collectAsStateWithLifecycle()
    val totalCount by viewModel.totalCount.collectAsStateWithLifecycle()
    val isLoading by viewModel.isLoading.collectAsStateWithLifecycle()
    val filterLoadFailed by viewModel.filterLoadFailed.collectAsStateWithLifecycle()
    val protectionUptimeMs by viewModel.protectionUptimeMs.collectAsStateWithLifecycle()
    val routingMode by viewModel.routingMode.collectAsStateWithLifecycle()
    val privateDnsWarning by viewModel.privateDnsWarning.collectAsStateWithLifecycle()
    val pausedByTrusted by viewModel.pausedByTrusted.collectAsStateWithLifecycle()
    val pausedTrustedSsid by viewModel.pausedTrustedSsid.collectAsStateWithLifecycle()
    val vpnRevokedByAnotherApp by viewModel.vpnRevokedByAnotherApp.collectAsStateWithLifecycle()
    // Show the trusted-network paused state only while actually off.
    val showTrustedPause = pausedByTrusted && !vpnEnabled && !vpnConnecting && !vpnStopping
    val showRevokedWarning = vpnRevokedByAnotherApp && !vpnEnabled && !vpnConnecting && !vpnStopping
    val context = LocalContext.current
    var showRoutingModeSheet by rememberSaveable { mutableStateOf(false) }

    UiEventEffect(viewModel.events)

    LaunchedEffect(Unit) {
        viewModel.preloadFilter()
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
    ) {
        Scaffold(
            containerColor = Color.Transparent,
            topBar = {
                HomeAppBar(
                    isLoading = isLoading,
                    filterLoadFailed = filterLoadFailed,
                    viewModel = viewModel,
                    onNavigateToLogScreen = { onNavigateToLogScreen(LogFilterStatus.ALL) }
                )
            }
        ) { innerPadding ->
            val isRootMode = routingMode == AppPreferences.ROUTING_MODE_ROOT
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 24.dp)
                        .padding(bottom = 24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Spacer(modifier = Modifier.height(16.dp))

                    if (privateDnsWarning) {
                        PrivateDnsWarningCard()
                    }

                    if (showRevokedWarning) {
                        VpnRevokedWarningCard(
                            onReconnect = {
                                viewModel.dismissVpnRevokedWarning()
                                if (!vpnConnecting && !vpnStopping) {
                                    onRequestVpnPermission()
                                }
                            },
                            onDismiss = {
                                viewModel.dismissVpnRevokedWarning()
                            }
                        )
                    }

                    HomeStatusHeader(
                        vpnStopping = vpnStopping,
                        vpnConnecting = vpnConnecting,
                        vpnEnabled = vpnEnabled,
                        showTrustedPause = showTrustedPause,
                        isRootMode = isRootMode,
                        pausedTrustedSsid = pausedTrustedSsid,
                        routingMode = routingMode,
                        onRoutingModeClick = { showRoutingModeSheet = true }
                    )

                    Spacer(modifier = Modifier.height(16.dp))

            val haptic = LocalHapticFeedback.current
            val isFirstVpnChange = remember { mutableStateOf(true) }
            LaunchedEffect(vpnEnabled) {
                if (isFirstVpnChange.value) {
                    isFirstVpnChange.value = false
                } else {
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                }
            }

            // Power button — never blocked by filter loading
            PowerButton(
                isActive = vpnEnabled,
                isConnecting = vpnConnecting,
                isStopping = vpnStopping,
                onClick = {
                    if (!vpnConnecting && !vpnStopping) {
                        if (vpnEnabled) {
                            viewModel.stopVpn(context)
                        } else {
                            viewModel.dismissVpnRevokedWarning()
                            onRequestVpnPermission()
                        }
                    }
                }
            )

            Spacer(modifier = Modifier.height(36.dp))
            // Stats cards
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(IntrinsicSize.Min),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                StatCard(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                    icon = Icons.Default.QueryStats,
                    label = stringResource(R.string.total_queries),
                    value = formatCount(totalCount),
                    color = MaterialTheme.colorScheme.secondary,
                    showChevron = true,
                    onClick = { onNavigateToLogScreen(LogFilterStatus.ALL) }
                )
                StatCard(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                    icon = Icons.Default.Block,
                    label = stringResource(R.string.blocked_queries),
                    value = formatCount(blockedCount),
                    color = DangerRed,
                    showChevron = true,
                    onClick = { onNavigateToLogScreen(LogFilterStatus.BLOCKED) }
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            // Block rate + Data saved + Uptime card
            val dataSavedKb = blockedCount * AVG_AD_SIZE_KB
            HomeBlockRateCard(
                totalCount = totalCount,
                blockedCount = blockedCount,
                domainCount = domainCount
            )

            Spacer(modifier = Modifier.height(12.dp))

            // Data saved + Protection uptime row
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(IntrinsicSize.Min),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                StatCard(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                    icon = Icons.Default.DataSaverOn,
                    label = stringResource(R.string.home_data_saved),
                    value = formatDataSize(dataSavedKb),
                    color = MaterialTheme.colorScheme.primary
                )
                StatCard(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight(),
                    icon = Icons.Default.Timer,
                    label = stringResource(R.string.home_protection_uptime),
                    value = formatUptimeShort(protectionUptimeMs),
                    color = AccentBlue
                )
            }

            Spacer(modifier = Modifier.height(24.dp))
        }
        }

        if (showRoutingModeSheet) {
            val isRootAvailable by viewModel.isRootAvailable.collectAsStateWithLifecycle()
            val activeWgProfile by viewModel.activeWgProfile.collectAsStateWithLifecycle()
            val activeProxyProfile by viewModel.activeProxyProfile.collectAsStateWithLifecycle()
            val activeSsProfile by viewModel.activeSsProfile.collectAsStateWithLifecycle()
            val activeProxyType by viewModel.activeProxyType.collectAsStateWithLifecycle()

            RoutingModeBottomSheet(
                currentMode = routingMode,
                isRootAvailable = isRootAvailable,
                activeWgProfile = activeWgProfile,
                activeProxyProfile = activeProxyProfile,
                activeSsProfile = activeSsProfile,
                activeProxyType = activeProxyType,
                onSelectMode = { mode ->
                    viewModel.setRoutingMode(mode)
                    showRoutingModeSheet = false
                },
                onConfigureProxyVpn = {
                    showRoutingModeSheet = false
                    onNavigateToProxyVpn()
                },
                onDismiss = { showRoutingModeSheet = false }
            )
        }
    }
}
}