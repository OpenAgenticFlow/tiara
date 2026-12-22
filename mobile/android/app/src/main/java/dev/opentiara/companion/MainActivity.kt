package dev.opentiara.companion

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.HapticFeedbackConstants
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBars
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.opentiara.companion.ui.components.CompanionBottomBar
import dev.opentiara.companion.ui.components.DemoTakeoverSheet
import dev.opentiara.companion.ui.components.FloatingCompanionHeader
import dev.opentiara.companion.ui.components.HardwareKeySheet
import dev.opentiara.companion.ui.components.KillSwitchConfirmSheet
import dev.opentiara.companion.ui.components.ManualPairingSheet
import dev.opentiara.companion.ui.components.QuickMenuSheet
import dev.opentiara.companion.ui.components.ReceiptDetailSheet
import dev.opentiara.companion.ui.components.RestrictedSmsGuideSheet
import dev.opentiara.companion.ui.screens.ActivityTimelineScreen
import dev.opentiara.companion.ui.screens.HomeInboxScreen
import dev.opentiara.companion.ui.screens.ShieldVaultScreen
import dev.opentiara.companion.ui.screens.WelcomeOnboardingScreen
import dev.opentiara.companion.ui.theme.TiaraColors
import dev.opentiara.companion.ui.theme.TiaraTheme

class MainActivity : AppCompatActivity() {

    private lateinit var controller: CompanionController
    private var smsPermissionAttempted = false

    private val qrScanLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode != RESULT_OK) return@registerForActivityResult
        val rawQr = result.data?.getStringExtra(QrScanActivity.EXTRA_QR_RAW)
        controller.handleScannedQr(rawQr) { startQrPairingFlow() }
    }

    private val cameraPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            controller.dismissRecoveryNotice()
            launchQrScanner()
        } else {
            controller.showRecoveryNotice(
                RecoveryNotice(
                    title = "Camera Permission Needed",
                    message = "Allow Camera access in App Settings to scan the terminal QR code, or enter pairing details manually.",
                    primary = RecoveryAction("Open App Info") { openAppSettings() },
                    secondary = RecoveryAction("Enter Manually") { controller.openManualPairingSheet() },
                ),
            )
        }
    }

    private val smsPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        controller.refreshPermissions()
        if (granted) {
            controller.dismissRecoveryNotice()
            controller.setStatusBanner("SMS Blind 2FA access granted.")
            performHaptic(confirm = true)
        } else {
            controller.setRestrictedSmsSheetVisible(true)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT),
        )

        controller = CompanionController(this)
        controller.applyDebugE2eIntentExtras(intent)

        setContent {
            TiaraTheme {
                OpenTiaraCompanionRoot(
                    uiState = controller.uiState,
                    onScanQr = { startQrPairingFlow() },
                    onOpenBrowser = { openLiveBrowserOrDemoSheet() },
                    onOpenNotificationAccess = { openNotificationListenerSettings() },
                    onRequestSmsAccess = { requestOrOpenSmsPermission() },
                    onOpenAppSettings = { openAppSettings() },
                    onApproveTicket = { ticket ->
                        controller.approveTicket(
                            ticket = ticket,
                            requestBiometric = { title, subtitle, onSuccess, onError ->
                                BiometricApprovalHelper.promptForApproval(
                                    context = this,
                                    title = title,
                                    subtitle = subtitle,
                                    onSuccess = onSuccess,
                                    onError = onError,
                                )
                            },
                            onCompleteHaptic = { ok -> performHaptic(confirm = ok) },
                        )
                    },
                    onRejectTicket = { id ->
                        controller.rejectTicket(id) { performHaptic(confirm = false) }
                    },
                    onDeliverOtp = { ticket, digits ->
                        controller.deliverManualOtp(ticket, digits) { ok -> performHaptic(confirm = ok) }
                    },
                    onConfirmKillAll = {
                        controller.killAll { ok -> performHaptic(confirm = ok) }
                    },
                    onCompleteDemoTakeover = {
                        controller.completeDemoTakeover { ok -> performHaptic(confirm = ok) }
                    },
                    controller = controller,
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        controller.applyDebugE2eIntentExtras(intent)
    }

    override fun onResume() {
        super.onResume()
        controller.startPolling()
    }

    override fun onPause() {
        controller.stopPolling()
        super.onPause()
    }

    override fun onDestroy() {
        controller.destroy()
        super.onDestroy()
    }

    private fun performHaptic(confirm: Boolean) {
        val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            if (confirm) HapticFeedbackConstants.CONFIRM else HapticFeedbackConstants.REJECT
        } else {
            HapticFeedbackConstants.KEYBOARD_TAP
        }
        window.decorView.performHapticFeedback(code)
    }

    private fun startQrPairingFlow() {
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            launchQrScanner()
        } else {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    private fun launchQrScanner() {
        qrScanLauncher.launch(Intent(this, QrScanActivity::class.java))
    }

    private fun openLiveBrowserOrDemoSheet() {
        if (controller.uiState.isDemoMode) {
            controller.setDemoTakeoverSheetVisible(true)
            return
        }
        openPocketInboxWebView()
    }

    private fun openPocketInboxWebView() {
        val cfg = controller.uiState.config
        try {
            val safeHub = OtpExtractor.validateHubUrl(cfg.hubUrl)
            if (cfg.pairToken.isBlank()) {
                controller.showRecoveryNotice(
                    RecoveryNotice(
                        title = "Not Paired Yet",
                        message = "Scan the QR code from `npx opentiara` or enter pairing details manually first.",
                        primary = RecoveryAction("Scan QR") { startQrPairingFlow() },
                        secondary = RecoveryAction("Enter Manually") { controller.openManualPairingSheet() },
                    ),
                )
                return
            }
            val intent = Intent(this, PocketInboxActivity::class.java).apply {
                putExtra(PocketInboxActivity.EXTRA_HUB_URL, safeHub)
                putExtra(PocketInboxActivity.EXTRA_PAIR_TOKEN, cfg.pairToken)
            }
            startActivity(intent)
        } catch (e: Exception) {
            controller.showRecoveryNotice(
                RecoveryNotice(
                    title = "Invalid Hub URL",
                    message = e.message ?: "Use HTTPS (Tailscale Serve / Cloudflare Tunnel) or http://127.0.0.1.",
                    primary = RecoveryAction("Edit Pairing") { controller.openManualPairingSheet() },
                ),
            )
        }
    }

    private fun openNotificationListenerSettings() {
        try {
            startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
        } catch (_: Exception) {
            openAppSettings()
        }
    }

    private fun requestOrOpenSmsPermission() {
        val granted = checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED
        if (granted) {
            controller.refreshPermissions()
            controller.setStatusBanner("SMS Blind 2FA access is already enabled.")
            return
        }
        if (!smsPermissionAttempted || shouldShowRequestPermissionRationale(Manifest.permission.RECEIVE_SMS)) {
            smsPermissionAttempted = true
            smsPermissionLauncher.launch(Manifest.permission.RECEIVE_SMS)
        } else {
            controller.setRestrictedSmsSheetVisible(true)
        }
    }

    private fun openAppSettings() {
        val appInfo = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
        }
        try {
            startActivity(appInfo)
        } catch (_: ActivityNotFoundException) {
            // ignore
        }
    }
}

@Composable
private fun OpenTiaraCompanionRoot(
    uiState: CompanionUiState,
    controller: CompanionController,
    onScanQr: () -> Unit,
    onOpenBrowser: () -> Unit,
    onOpenNotificationAccess: () -> Unit,
    onRequestSmsAccess: () -> Unit,
    onOpenAppSettings: () -> Unit,
    onApproveTicket: (HandoffTicketItem) -> Unit,
    onRejectTicket: (String) -> Unit,
    onDeliverOtp: (HandoffTicketItem, String) -> Unit,
    onConfirmKillAll: () -> Unit,
    onCompleteDemoTakeover: () -> Unit,
) {
    if (uiState.showWelcomeOnboarding) {
        WelcomeOnboardingScreen(
            recoveryNotice = uiState.recoveryNotice,
            onDismissRecovery = { controller.dismissRecoveryNotice() },
            onScanQr = onScanQr,
            onTryDemo = { controller.enterDemoMode() },
            onEnterManually = { controller.openManualPairingSheet() },
        )
    } else {
        val statusBarTop = WindowInsets.statusBars.asPaddingValues().calculateTopPadding()
        val headerClearance = statusBarTop + 106.dp

        Scaffold(
            containerColor = TiaraColors.CanvasWhite,
            contentWindowInsets = WindowInsets(0, 0, 0, 0),
            bottomBar = {
                CompanionBottomBar(
                    activeTab = uiState.activeTab,
                    waitingCount = uiState.waitingTickets.size,
                    onSelectTab = { controller.selectTab(it) },
                )
            },
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(TiaraColors.CanvasWhite)
                    .padding(bottom = innerPadding.calculateBottomPadding()),
            ) {
                when (uiState.activeTab) {
                    CompanionTab.HOME -> HomeInboxScreen(
                        uiState = uiState,
                        topContentPadding = headerClearance,
                        onDismissRecovery = { controller.dismissRecoveryNotice() },
                        onDismissStatusBanner = { controller.dismissStatusBanner() },
                        onApproveTicket = onApproveTicket,
                        onRejectTicket = onRejectTicket,
                        onDeliverOtp = onDeliverOtp,
                        onOpenBrowser = onOpenBrowser,
                        onOpenShieldSetup = { controller.selectTab(CompanionTab.SHIELD) },
                        onViewAllActivity = { controller.selectTab(CompanionTab.ACTIVITY) },
                        onSelectReceipt = { controller.openReceiptDetail(it) },
                        onScanQr = onScanQr,
                        onReplayDemo = { controller.replayDemoMode() },
                        onExitDemo = { controller.exitDemoMode() },
                    )

                    CompanionTab.ACTIVITY -> ActivityTimelineScreen(
                        uiState = uiState,
                        topContentPadding = headerClearance,
                        onSelectFilter = { controller.setActivityFilter(it) },
                        onSelectReceipt = { controller.openReceiptDetail(it) },
                    )

                    CompanionTab.SHIELD -> ShieldVaultScreen(
                        uiState = uiState,
                        topContentPadding = headerClearance,
                        onOpenHardwareKeySheet = { controller.setHardwareKeySheetVisible(true) },
                        onToggleRelay = { controller.toggleRelay(it) },
                        onToggleBiometricCritical = { controller.toggleBiometricCritical(it) },
                        onOpenNotificationAccess = onOpenNotificationAccess,
                        onRequestSmsAccess = onRequestSmsAccess,
                        onScanNewQr = onScanQr,
                        onEditPairing = { controller.openManualPairingSheet() },
                        onRequestKillSwitch = { controller.setKillConfirmVisible(true) },
                    )
                }

                FloatingCompanionHeader(
                    uiState = uiState,
                    onMenuClick = { controller.setQuickMenuVisible(true) },
                    onMascotClick = {
                        if (uiState.isPaired && !uiState.isDemoMode) {
                            controller.refreshAllStatus(showRecoveryOnFailure = true)
                        } else {
                            controller.setQuickMenuVisible(true)
                        }
                    },
                    onRightActionClick = {
                        when {
                            uiState.waitingTickets.isNotEmpty() -> controller.setKillConfirmVisible(true)
                            uiState.isPaired && !uiState.isConnected && !uiState.isDemoMode ->
                                controller.refreshAllStatus(showRecoveryOnFailure = true)
                            else -> onScanQr()
                        }
                    },
                    modifier = Modifier.align(Alignment.TopCenter),
                )
            }
        }
    }

    if (uiState.showManualPairingSheet) {
        ManualPairingSheet(
            initialConfig = uiState.config,
            onDismiss = { controller.dismissManualPairingSheet() },
            onSave = { hub, token, origin ->
                controller.saveManualPairing(hub, token, origin, onScanQr)
            },
        )
    }

    if (uiState.showQuickMenuSheet) {
        QuickMenuSheet(
            isPaired = uiState.isPaired,
            isDemoMode = uiState.isDemoMode,
            hubHost = CompanionUiMapper.extractHostDisplay(uiState.config.hubUrl),
            onDismiss = { controller.setQuickMenuVisible(false) },
            onScanQr = onScanQr,
            onManualPairing = { controller.openManualPairingSheet() },
            onOpenBrowser = onOpenBrowser,
            onToggleDemo = {
                if (uiState.isDemoMode) controller.exitDemoMode() else controller.enterDemoMode()
            },
            onKillSwitch = { controller.setKillConfirmVisible(true) },
            onUnpair = { controller.unpairDevice() },
        )
    }

    uiState.selectedReceipt?.let { receipt ->
        ReceiptDetailSheet(
            ticket = receipt,
            onDismiss = { controller.openReceiptDetail(null) },
        )
    }

    if (uiState.showKillConfirmSheet) {
        KillSwitchConfirmSheet(
            onDismiss = { controller.setKillConfirmVisible(false) },
            onConfirmKill = onConfirmKillAll,
        )
    }

    if (uiState.showRestrictedSmsSheet) {
        RestrictedSmsGuideSheet(
            onDismiss = { controller.setRestrictedSmsSheetVisible(false) },
            onOpenAppInfo = onOpenAppSettings,
            onOpenNotificationAccess = onOpenNotificationAccess,
        )
    }

    if (uiState.showHardwareKeySheet) {
        HardwareKeySheet(
            meta = uiState.deviceKeyMeta,
            registered = uiState.deviceKeyRegistered,
            onDismiss = { controller.setHardwareKeySheetVisible(false) },
        )
    }

    if (uiState.showDemoTakeoverSheet) {
        DemoTakeoverSheet(
            selectedSlot = uiState.demoSelectedSlot,
            onSelectSlot = { controller.selectDemoSlot(it) },
            onHandBack = onCompleteDemoTakeover,
            onDismiss = { controller.setDemoTakeoverSheetVisible(false) },
        )
    }
}
