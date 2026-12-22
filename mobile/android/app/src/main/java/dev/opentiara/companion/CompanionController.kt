package dev.opentiara.companion

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.util.concurrent.Executors

/**
 * Main-thread Compose state controller for OpenTiara Companion.
 * Handles Hub health polling, Keystore ECDSA P-256 device registration & signing,
 * Blind OTP manual relay, QR/manual pairing, and Interactive Demo mode.
 */
class CompanionController(
    private val context: Context,
    private val store: OtpConfigStore = OtpConfigStore(context),
    private val approvalSigner: ApprovalSigner = AndroidKeyStoreApprovalSigner(),
    private val demoEngine: DemoSandboxEngine = DemoSandboxEngine(),
) {
    var uiState by mutableStateOf(CompanionUiState(config = store.load()))
        private set

    private val networkExecutor = Executors.newSingleThreadExecutor()
    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile
    private var registeredKeyHubUrl: String? = null
    private var pollingActive = false

    private val pollRunnable = object : Runnable {
        override fun run() {
            if (!pollingActive) return
            val cfg = uiState.config
            if (!uiState.isDemoMode && cfg.pairToken.isNotBlank()) {
                checkHubHealthAsync(cfg, showRecoveryOnFailure = false)
            }
            mainHandler.postDelayed(this, POLL_INTERVAL_MS)
        }
    }

    init {
        val current = uiState.config
        if (!current.keyError.isNullOrBlank()) {
            uiState = uiState.copy(
                recoveryNotice = RecoveryNotice(
                    title = "Keystore Token Reset",
                    message = current.keyError,
                    primary = RecoveryAction("Enter Manually") { openManualPairingSheet() },
                ),
            )
        }
        loadDeviceKeyMetadataAsync()
    }

    fun startPolling() {
        refreshPermissions()
        pollingActive = true
        mainHandler.removeCallbacks(pollRunnable)
        mainHandler.post(pollRunnable)
    }

    fun stopPolling() {
        pollingActive = false
        mainHandler.removeCallbacks(pollRunnable)
    }

    fun destroy() {
        stopPolling()
        networkExecutor.shutdownNow()
    }

    fun selectTab(tab: CompanionTab) {
        uiState = uiState.copy(activeTab = tab)
    }

    fun setActivityFilter(filter: ActivityFilter) {
        uiState = uiState.copy(activityFilter = filter)
    }

    fun openReceiptDetail(ticket: HandoffTicketItem?) {
        uiState = uiState.copy(selectedReceipt = ticket)
    }

    fun openManualPairingSheet() {
        uiState = uiState.copy(showManualPairingSheet = true, showQuickMenuSheet = false)
    }

    fun dismissManualPairingSheet() {
        uiState = uiState.copy(showManualPairingSheet = false)
    }

    fun setQuickMenuVisible(visible: Boolean) {
        uiState = uiState.copy(showQuickMenuSheet = visible)
    }

    fun setKillConfirmVisible(visible: Boolean) {
        uiState = uiState.copy(showKillConfirmSheet = visible, showQuickMenuSheet = false)
    }

    fun setRestrictedSmsSheetVisible(visible: Boolean) {
        uiState = uiState.copy(showRestrictedSmsSheet = visible)
    }

    fun setHardwareKeySheetVisible(visible: Boolean) {
        uiState = uiState.copy(showHardwareKeySheet = visible)
    }

    fun setDemoTakeoverSheetVisible(visible: Boolean) {
        uiState = uiState.copy(showDemoTakeoverSheet = visible)
    }

    fun selectDemoSlot(slot: String) {
        uiState = uiState.copy(demoSelectedSlot = slot)
    }

    fun dismissRecoveryNotice() {
        uiState = uiState.copy(recoveryNotice = null)
    }

    fun dismissStatusBanner() {
        uiState = uiState.copy(statusBanner = null)
    }

    fun showRecoveryNotice(notice: RecoveryNotice) {
        uiState = uiState.copy(recoveryNotice = notice)
    }

    fun setStatusBanner(message: String) {
        uiState = uiState.copy(statusBanner = message)
    }

    fun refreshPermissions() {
        val smsGranted = context.checkSelfPermission(Manifest.permission.RECEIVE_SMS) ==
            PackageManager.PERMISSION_GRANTED
        val notifGranted = BlindNotificationListenerService.isPermissionGranted(context)
        val notifActive = BlindNotificationListenerService.isConnected
        uiState = uiState.copy(
            smsGranted = smsGranted,
            notifGranted = notifGranted,
            notifActive = notifActive,
        )
    }

    fun refreshAllStatus(showRecoveryOnFailure: Boolean = false) {
        refreshPermissions()
        if (uiState.isDemoMode) {
            setStatusBanner("Sandbox Preview active · Pair your PC anytime.")
            return
        }
        val cfg = store.load()
        uiState = uiState.copy(config = cfg)
        if (cfg.pairToken.isBlank()) {
            uiState = uiState.copy(hubStatus = null, isRefreshing = false)
            return
        }
        uiState = uiState.copy(isRefreshing = true)
        checkHubHealthAsync(cfg, showRecoveryOnFailure)
    }

    fun applyDebugE2eIntentExtras(incoming: Intent?): Boolean {
        if (!BuildConfig.DEBUG || incoming == null) return false
        val extraHub = incoming.getStringExtra("hub_url")
        val extraToken = incoming.getStringExtra("pair_token")
        val extraOrigin = incoming.getStringExtra("allowed_origin")
        if (extraHub.isNullOrBlank() || extraToken.isNullOrBlank()) return false
        val relayFlag = incoming.getBooleanExtra("relay_enabled", true)
        return try {
            val updated = CompanionConfig(
                hubUrl = extraHub,
                pairToken = extraToken,
                allowedOrigin = extraOrigin ?: OtpConfigStore.DEFAULT_ALLOWED_ORIGIN,
                relayEnabled = relayFlag,
                biometricCritical = false,
            )
            store.save(updated)
            val reloaded = store.load()
            registeredKeyHubUrl = null
            uiState = uiState.copy(
                config = reloaded,
                isDemoMode = false,
                activeTab = CompanionTab.HOME,
                recoveryNotice = null,
            )
            refreshAllStatus(showRecoveryOnFailure = false)
            true
        } catch (_: Exception) {
            false
        }
    }

    fun enterDemoMode() {
        val snap = demoEngine.reset()
        uiState = uiState.copy(
            isDemoMode = true,
            activeTab = CompanionTab.HOME,
            demoTickets = snap.waiting,
            demoCompletedReceipts = snap.completed,
            showQuickMenuSheet = false,
            recoveryNotice = null,
            statusBanner = "Interactive Demo started — try approving the request below.",
        )
    }

    fun replayDemoMode() {
        val snap = demoEngine.reset()
        uiState = uiState.copy(
            isDemoMode = true,
            activeTab = CompanionTab.HOME,
            demoTickets = snap.waiting,
            demoCompletedReceipts = snap.completed,
            statusBanner = "Demo reset — ready to try again.",
        )
    }

    fun exitDemoMode() {
        uiState = uiState.copy(
            isDemoMode = false,
            showQuickMenuSheet = false,
            showDemoTakeoverSheet = false,
            statusBanner = null,
        )
    }

    fun handleScannedQr(rawQr: String?, onRequestRescan: () -> Unit) {
        when (val parsed = PairingQrParser.parse(rawQr)) {
            is QrParseResult.Success -> {
                val cfg = store.load()
                val updated = CompanionConfig(
                    hubUrl = parsed.payload.hubUrl,
                    pairToken = parsed.payload.pairToken,
                    allowedOrigin = parsed.payload.allowedOrigin ?: cfg.allowedOrigin,
                    relayEnabled = true,
                    biometricCritical = cfg.biometricCritical,
                )
                try {
                    store.save(updated)
                    val reloaded = store.load()
                    registeredKeyHubUrl = null
                    uiState = uiState.copy(
                        config = reloaded,
                        isDemoMode = false,
                        activeTab = CompanionTab.HOME,
                        recoveryNotice = null,
                        statusBanner = "Paired securely via Android Keystore. Connecting…",
                    )
                    checkHubHealthAsync(reloaded, showRecoveryOnFailure = true)
                } catch (e: Exception) {
                    showRecoveryNotice(
                        RecoveryNotice(
                            title = "Could Not Save Pairing",
                            message = e.message ?: "Unexpected storage error.",
                            primary = RecoveryAction("Scan Again", onRequestRescan),
                            secondary = RecoveryAction("Enter Manually") { openManualPairingSheet() },
                        ),
                    )
                }
            }

            is QrParseResult.Failure -> {
                val title = when (parsed.code) {
                    QrErrorCode.INSECURE_HUB_URL -> "Cleartext Hub URL Rejected"
                    QrErrorCode.MISSING_PAIR_TOKEN -> "QR Missing Pairing Token"
                    QrErrorCode.INVALID_QR_FORMAT -> "Invalid Pairing QR Code"
                }
                showRecoveryNotice(
                    RecoveryNotice(
                        title = title,
                        message = parsed.message,
                        primary = RecoveryAction("Scan Again", onRequestRescan),
                        secondary = RecoveryAction("Enter Manually") { openManualPairingSheet() },
                    ),
                )
            }
        }
    }

    fun saveManualPairing(
        rawHub: String,
        rawToken: String,
        rawOrigin: String,
        onRequestScanQr: () -> Unit,
    ): String? {
        val current = store.load()
        return try {
            val updated = CompanionConfig(
                hubUrl = rawHub,
                pairToken = rawToken,
                allowedOrigin = rawOrigin,
                relayEnabled = if (current.pairToken.isBlank()) true else current.relayEnabled,
                biometricCritical = current.biometricCritical,
            )
            store.save(updated)
            val reloaded = store.load()
            if (reloaded.pairToken.isBlank()) {
                return "Enter the pairing token from `npx opentiara` or scan the QR code."
            }
            registeredKeyHubUrl = null
            uiState = uiState.copy(
                config = reloaded,
                isDemoMode = false,
                activeTab = CompanionTab.HOME,
                showManualPairingSheet = false,
                recoveryNotice = null,
                statusBanner = "Saved securely in Android Keystore. Connecting…",
            )
            checkHubHealthAsync(reloaded, showRecoveryOnFailure = true)
            null
        } catch (e: SecurityException) {
            e.message ?: "Use HTTPS (Tailscale Serve / Cloudflare Tunnel) or http://127.0.0.1."
        } catch (e: Exception) {
            e.message ?: "Check Hub URL format and try again."
        }
    }

    fun unpairDevice() {
        store.clearPairingToken()
        registeredKeyHubUrl = null
        val reloaded = store.load()
        uiState = uiState.copy(
            config = reloaded,
            hubStatus = null,
            isDemoMode = false,
            deviceKeyRegistered = false,
            showQuickMenuSheet = false,
            recoveryNotice = null,
            statusBanner = null,
        )
    }

    fun toggleRelay(enabled: Boolean) {
        val current = store.load()
        try {
            val updated = current.copy(relayEnabled = enabled)
            store.save(updated)
            uiState = uiState.copy(
                config = store.load(),
                statusBanner = if (enabled) {
                    "Auto Blind 2FA relay enabled (0 B to LLM)."
                } else {
                    "Auto Blind 2FA relay paused."
                },
            )
        } catch (e: Exception) {
            showRecoveryNotice(
                RecoveryNotice(
                    title = "Could Not Update Relay",
                    message = e.message ?: "Verify Hub URL before enabling relay.",
                    primary = RecoveryAction("Edit Pairing") { openManualPairingSheet() },
                ),
            )
        }
    }

    fun toggleBiometricCritical(enabled: Boolean) {
        val current = store.load()
        try {
            store.save(current.copy(biometricCritical = enabled))
            uiState = uiState.copy(
                config = store.load(),
                statusBanner = if (enabled) {
                    "Biometric confirmation enabled for critical approvals."
                } else {
                    "Biometric confirmation set to optional (hardware P-256 signing still active)."
                },
            )
        } catch (_: Exception) {
            // ignore
        }
    }

    fun approveTicket(
        ticket: HandoffTicketItem,
        requestBiometric: (title: String, subtitle: String, onSuccess: () -> Unit, onError: (String) -> Unit) -> Unit,
        onCompleteHaptic: (Boolean) -> Unit,
    ) {
        if (uiState.isDemoMode) {
            val snap = demoEngine.approveTicket(ticket.id)
            uiState = uiState.copy(
                demoTickets = snap.waiting,
                demoCompletedReceipts = snap.completed,
                statusBanner = "Approved & signed (ECDSA P-256) · Next: Blind 2FA code.",
            )
            onCompleteHaptic(true)
            return
        }

        val needsBiometric = uiState.config.biometricCritical &&
            ticket.riskLevel.equals("critical", ignoreCase = true)

        if (needsBiometric) {
            requestBiometric(
                "Approve critical action",
                CompanionUiMapper.humanizeTicketTitle(ticket),
                { executeLiveApprove(ticket, onCompleteHaptic) },
                { err ->
                    setStatusBanner(err)
                    onCompleteHaptic(false)
                },
            )
        } else {
            executeLiveApprove(ticket, onCompleteHaptic)
        }
    }

    private fun executeLiveApprove(
        ticket: HandoffTicketItem,
        onCompleteHaptic: (Boolean) -> Unit,
    ) {
        val cfg = store.load()
        uiState = uiState.copy(busyTicketIds = uiState.busyTicketIds + ticket.id)
        networkExecutor.execute {
            var proof: SignedApprovalProof? = null
            if (!ticket.approvalNonce.isNullOrBlank()) {
                try {
                    if (registeredKeyHubUrl != cfg.hubUrl) {
                        val meta = approvalSigner.getOrCreatePublicKey()
                        if (BlindOtpClient.registerDeviceKey(
                                cfg.hubUrl,
                                cfg.pairToken,
                                meta,
                                "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
                            )
                        ) {
                            registeredKeyHubUrl = cfg.hubUrl
                        }
                    }
                    proof = approvalSigner.signApproval(
                        ticketId = ticket.id,
                        origin = ticket.origin,
                        action = ticket.action,
                        riskLevel = ticket.riskLevel,
                        approvalNonce = ticket.approvalNonce,
                    )
                } catch (_: Exception) {
                    proof = null
                }
            }
            val ok = BlindOtpClient.approveTicket(
                hubUrl = cfg.hubUrl,
                pairToken = cfg.pairToken,
                ticketId = ticket.id,
                signedProof = proof,
            )
            mainHandler.post {
                uiState = uiState.copy(
                    busyTicketIds = uiState.busyTicketIds - ticket.id,
                    deviceKeyRegistered = registeredKeyHubUrl == cfg.hubUrl,
                )
                onCompleteHaptic(ok)
                if (ok) {
                    setStatusBanner(
                        if (proof != null) {
                            "Approved & hardware-signed (P-256 · ${proof.keyId.take(8)})."
                        } else {
                            "Approved cleanly."
                        },
                    )
                    checkHubHealthAsync(cfg, showRecoveryOnFailure = false)
                } else {
                    showRecoveryNotice(
                        RecoveryNotice(
                            title = "Approval Failed",
                            message = "Could not reach Hub to submit approval. Retry or check connection.",
                            primary = RecoveryAction("Retry") { refreshAllStatus(true) },
                        ),
                    )
                }
            }
        }
    }

    fun rejectTicket(ticketId: String, onCompleteHaptic: (Boolean) -> Unit) {
        if (uiState.isDemoMode) {
            val snap = demoEngine.rejectTicket(ticketId)
            uiState = uiState.copy(
                demoTickets = snap.waiting,
                demoCompletedReceipts = snap.completed,
                statusBanner = "Request rejected — agent halted.",
            )
            onCompleteHaptic(true)
            return
        }
        val cfg = store.load()
        uiState = uiState.copy(busyTicketIds = uiState.busyTicketIds + ticketId)
        networkExecutor.execute {
            val ok = BlindOtpClient.rejectTicket(cfg.hubUrl, cfg.pairToken, ticketId)
            mainHandler.post {
                uiState = uiState.copy(busyTicketIds = uiState.busyTicketIds - ticketId)
                onCompleteHaptic(ok)
                if (ok) {
                    setStatusBanner("Rejected — agent halted safely.")
                    checkHubHealthAsync(cfg, showRecoveryOnFailure = false)
                }
            }
        }
    }

    fun deliverManualOtp(
        ticket: HandoffTicketItem,
        rawDigits: String,
        onCompleteHaptic: (Boolean) -> Unit,
    ) {
        val digits = rawDigits.filter { it.isDigit() }
        if (digits.length < 4) return

        if (uiState.isDemoMode) {
            val (ok, snap) = demoEngine.deliverOtp(ticket.id, digits)
            if (ok) {
                uiState = uiState.copy(
                    demoTickets = snap.waiting,
                    demoCompletedReceipts = snap.completed,
                    statusBanner = "Blind 2FA •••••• injected (0 B to LLM) · Next: 5s Live Takeover.",
                )
            }
            onCompleteHaptic(ok)
            return
        }

        val cfg = store.load()
        uiState = uiState.copy(busyTicketIds = uiState.busyTicketIds + ticket.id)
        networkExecutor.execute {
            val res = BlindOtpClient.deliver(
                hubUrl = cfg.hubUrl,
                pairToken = cfg.pairToken,
                origin = ticket.origin,
                message = "Verification code $digits",
                source = "android_companion_manual",
                runId = ticket.id,
            )
            mainHandler.post {
                uiState = uiState.copy(busyTicketIds = uiState.busyTicketIds - ticket.id)
                onCompleteHaptic(res.ok)
                setStatusBanner(
                    if (res.ok) {
                        "Blind 2FA ${res.masked ?: "••••••"} injected (0 B to LLM)."
                    } else {
                        "Blind 2FA delivery failed (${res.errorCode ?: res.statusCode})."
                    },
                )
                checkHubHealthAsync(cfg, showRecoveryOnFailure = false)
            }
        }
    }

    fun completeDemoTakeover(onCompleteHaptic: (Boolean) -> Unit) {
        val activeTakeover = uiState.demoTickets.firstOrNull { it.status == "LIVE_TAKEOVER" }
        val snap = if (activeTakeover != null) {
            demoEngine.completeTakeover(activeTakeover.id, uiState.demoSelectedSlot)
        } else {
            demoEngine.snapshot()
        }
        uiState = uiState.copy(
            demoTickets = snap.waiting,
            demoCompletedReceipts = snap.completed,
            showDemoTakeoverSheet = false,
            statusBanner = "Handed back to agent — demo complete!",
        )
        onCompleteHaptic(true)
    }

    fun killAll(onCompleteHaptic: (Boolean) -> Unit) {
        uiState = uiState.copy(showKillConfirmSheet = false)
        if (uiState.isDemoMode) {
            val snap = demoEngine.killAll()
            uiState = uiState.copy(
                demoTickets = snap.waiting,
                demoCompletedReceipts = snap.completed,
                statusBanner = "Kill Switch engaged — all demo agents halted.",
            )
            onCompleteHaptic(true)
            return
        }
        val cfg = store.load()
        if (cfg.pairToken.isBlank()) return
        networkExecutor.execute {
            val ok = BlindOtpClient.killAll(cfg.hubUrl, cfg.pairToken)
            mainHandler.post {
                onCompleteHaptic(ok)
                setStatusBanner(
                    if (ok) {
                        "Kill Switch engaged — all active agents halted."
                    } else {
                        "Kill Switch failed — verify Hub connectivity."
                    },
                )
                checkHubHealthAsync(cfg, showRecoveryOnFailure = false)
            }
        }
    }

    private fun loadDeviceKeyMetadataAsync() {
        networkExecutor.execute {
            val meta = try {
                approvalSigner.getOrCreatePublicKey()
            } catch (_: Exception) {
                null
            }
            mainHandler.post {
                if (meta != null) {
                    uiState = uiState.copy(deviceKeyMeta = meta)
                }
            }
        }
    }

    private fun ensureDeviceKeyRegisteredAsync(cfg: CompanionConfig) {
        if (cfg.hubUrl.isBlank() || cfg.pairToken.isBlank()) return
        if (registeredKeyHubUrl == cfg.hubUrl) return
        networkExecutor.execute {
            try {
                val meta = approvalSigner.getOrCreatePublicKey()
                val ok = BlindOtpClient.registerDeviceKey(
                    hubUrl = cfg.hubUrl,
                    pairToken = cfg.pairToken,
                    metadata = meta,
                    deviceLabel = "${Build.MANUFACTURER} ${Build.MODEL}".trim(),
                )
                if (ok) {
                    registeredKeyHubUrl = cfg.hubUrl
                    mainHandler.post {
                        uiState = uiState.copy(deviceKeyMeta = meta, deviceKeyRegistered = true)
                    }
                }
            } catch (_: Exception) {
                // Non-fatal if Keystore unavailable
            }
        }
    }

    private fun checkHubHealthAsync(cfg: CompanionConfig, showRecoveryOnFailure: Boolean) {
        networkExecutor.execute {
            val result = BlindOtpClient.checkHealth(cfg.hubUrl, cfg.pairToken)
            mainHandler.post {
                if (uiState.isDemoMode) return@post
                uiState = uiState.copy(hubStatus = result, isRefreshing = false)
                if (result.connected) {
                    ensureDeviceKeyRegisteredAsync(cfg)
                    if (uiState.recoveryNotice != null) {
                        uiState = uiState.copy(recoveryNotice = null)
                    }
                } else if (showRecoveryOnFailure) {
                    val notice = when (result.errorCode) {
                        "UNAUTHORIZED" -> RecoveryNotice(
                            title = "Pairing Token Rejected (401)",
                            message = "Your Hub rejected this token. Re-scan the latest QR code from `npx opentiara`.",
                            primary = RecoveryAction("Edit Pairing") { openManualPairingSheet() },
                        )
                        "RATE_LIMITED" -> RecoveryNotice(
                            title = "Too Many Attempts (429)",
                            message = "Wait 60 seconds before retrying connection.",
                            primary = RecoveryAction("Retry") { refreshAllStatus(true) },
                        )
                        "TLS_ERROR" -> RecoveryNotice(
                            title = "TLS Certificate Error",
                            message = "HTTPS handshake failed for ${CompanionUiMapper.extractHostDisplay(cfg.hubUrl)}.",
                            primary = RecoveryAction("Edit Hub URL") { openManualPairingSheet() },
                        )
                        else -> RecoveryNotice(
                            title = "Hub Unreachable",
                            message = "Could not reach ${CompanionUiMapper.extractHostDisplay(cfg.hubUrl)} (${result.errorCode ?: "NETWORK_ERROR"}).",
                            primary = RecoveryAction("Retry") { refreshAllStatus(true) },
                            secondary = RecoveryAction("Edit Pairing") { openManualPairingSheet() },
                        )
                    }
                    showRecoveryNotice(notice)
                }
            }
        }
    }

    companion object {
        private const val POLL_INTERVAL_MS = 2500L
    }
}
