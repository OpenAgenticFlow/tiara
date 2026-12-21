package dev.opentiara.companion

import android.Manifest
import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.appcompat.widget.SwitchCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import java.util.concurrent.Executors

@SuppressLint("SetTextI18n")
class MainActivity : AppCompatActivity() {

    private data class RecoveryAction(
        val label: String,
        val onClick: () -> Unit,
    )

    private data class RecoveryBannerState(
        val title: String,
        val message: String,
        val primary: RecoveryAction,
        val secondary: RecoveryAction? = null,
    )

    private lateinit var store: OtpConfigStore
    private lateinit var rootScroll: ScrollView

    // Error / Recovery Banner views
    private lateinit var errorBannerCard: LinearLayout
    private lateinit var errorBannerTitle: TextView
    private lateinit var errorBannerBody: TextView
    private lateinit var errorPrimaryBtn: Button
    private lateinit var errorSecondaryBtn: Button

    // Pocket Inbox Handoff Card views
    private lateinit var waitingBadge: TextView
    private lateinit var inboxSummaryText: TextView

    // Pairing Card views
    private lateinit var hubInput: EditText
    private lateinit var tokenInput: EditText
    private lateinit var originInput: EditText
    private lateinit var manualDetailsTitle: TextView

    // Status & Controls Card views
    private lateinit var hubStatusBadge: TextView
    private lateinit var notifStatusBadge: TextView
    private lateinit var smsStatusBadge: TextView
    private lateinit var relaySwitch: SwitchCompat
    private lateinit var statusFooterNote: TextView

    private val networkExecutor = Executors.newSingleThreadExecutor()
    private var lastHubStatus: HubStatusResult? = null
    private var smsPermissionAttempted = false
    private var suppressSwitchSave = false

    private val qrScanLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode != RESULT_OK) return@registerForActivityResult
        val rawQr = result.data?.getStringExtra(QrScanActivity.EXTRA_QR_RAW)
        handleScannedQr(rawQr)
    }

    private val cameraPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (granted) {
            clearErrorBanner()
            launchQrScanner()
        } else {
            showErrorBanner(
                RecoveryBannerState(
                    title = "Camera Permission Denied",
                    message = "Camera access is required to scan the terminal QR code. Grant Camera in App Settings or enter pairing details manually below.",
                    primary = RecoveryAction("Open App Settings") { openAppSettings() },
                    secondary = RecoveryAction("Enter Manually") { focusManualPairing() },
                ),
            )
        }
    }

    private val smsPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        updateLocalStatusBadges()
        if (granted) {
            clearErrorBanner()
            statusFooterNote.text = "SMS Blind-OTP permission granted."
        } else {
            showErrorBanner(
                RecoveryBannerState(
                    title = "SMS Permission Denied / Restricted",
                    message = "On Android 13–16 sideloaded APKs, open App Info -> ⋮ menu -> 'Allow restricted settings', then enable SMS permission (or use NotificationListener Blind-OTP).",
                    primary = RecoveryAction("Open App Info") { openAppSettings() },
                    secondary = RecoveryAction("Notification Access") { openNotificationListenerSettings() },
                ),
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = OtpConfigStore(this)
        applyDebugE2eIntentExtras(intent)

        val current = store.load()
        val contentView = buildUi(current)
        setContentView(contentView)

        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = true
            isAppearanceLightNavigationBars = true
        }
        val basePadH = (18 * resources.displayMetrics.density).toInt()
        val basePadTop = (16 * resources.displayMetrics.density).toInt()
        val basePadBottom = (28 * resources.displayMetrics.density).toInt()
        ViewCompat.setOnApplyWindowInsetsListener(contentView) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            val child = (view as? ScrollView)?.getChildAt(0)
            child?.setPadding(basePadH, bars.top + basePadTop, basePadH, bars.bottom + basePadBottom)
            insets
        }

        if (!current.keyError.isNullOrBlank()) {
            showErrorBanner(
                RecoveryBannerState(
                    title = "Keystore Token Reset",
                    message = current.keyError,
                    primary = RecoveryAction("Scan Pairing QR") { startQrPairingFlow() },
                    secondary = RecoveryAction("Enter Manually") { focusManualPairing() },
                ),
            )
        }

        refreshAllStatus()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (applyDebugE2eIntentExtras(intent)) {
            val updated = store.load()
            syncInputsFromConfig(updated)
            refreshAllStatus()
        }
    }

    override fun onResume() {
        super.onResume()
        updateLocalStatusBadges()
        val cfg = store.load()
        if (cfg.pairToken.isNotBlank()) {
            checkHubHealthAsync(cfg, showRecoveryOnFailure = false)
        }
    }

    override fun onDestroy() {
        networkExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun applyDebugE2eIntentExtras(incoming: Intent?): Boolean {
        if (!BuildConfig.DEBUG || incoming == null) return false
        val extraHub = incoming.getStringExtra("hub_url")
        val extraToken = incoming.getStringExtra("pair_token")
        val extraOrigin = incoming.getStringExtra("allowed_origin")
        if (extraHub.isNullOrBlank() || extraToken.isNullOrBlank()) return false
        val relayFlag = incoming.getBooleanExtra("relay_enabled", true)
        return try {
            store.save(
                CompanionConfig(
                    hubUrl = extraHub,
                    pairToken = extraToken,
                    allowedOrigin = extraOrigin ?: OtpConfigStore.DEFAULT_ALLOWED_ORIGIN,
                    relayEnabled = relayFlag,
                ),
            )
            true
        } catch (_: Exception) {
            false
        }
    }

    @SuppressLint("SetTextI18n")
    private fun buildUi(config: CompanionConfig): ScrollView {
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        rootScroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#F6F8FB"))
        }

        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(36), dp(18), dp(28))
        }

        val title = TextView(this).apply {
            text = "OpenTiara Android Companion"
            textSize = 22f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#0F172A"))
        }

        val subtitle = TextView(this).apply {
            text = "Zero-Knowledge Blind OTP Bridge · Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"
            textSize = 13f
            setTextColor(Color.parseColor("#64748B"))
            setPadding(0, dp(4), 0, dp(14))
        }

        fun makeCard(bgHex: String = "#FFFFFF", strokeHex: String = "#E2E8F0"): LinearLayout {
            return LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(16), dp(16), dp(16), dp(16))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor(bgHex))
                    cornerRadius = dp(16).toFloat()
                    setStroke(dp(1), Color.parseColor(strokeHex))
                }
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { bottomMargin = dp(14) }
            }
        }

        fun sectionHeader(text: String) = TextView(this).apply {
            this.text = text
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#475569"))
            letterSpacing = 0.05f
            setPadding(0, 0, 0, dp(8))
        }

        fun label(text: String) = TextView(this).apply {
            this.text = text
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#334155"))
            setPadding(0, dp(10), 0, dp(4))
        }

        fun field(value: String, hint: String, password: Boolean = false) = EditText(this).apply {
            setText(value)
            this.hint = hint
            textSize = 14f
            setTextColor(Color.parseColor("#0F172A"))
            setHintTextColor(Color.parseColor("#94A3B8"))
            setPadding(dp(12), dp(10), dp(12), dp(10))
            inputType = if (password) {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            } else {
                InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            }
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#F8FAFC"))
                cornerRadius = dp(10).toFloat()
                setStroke(dp(1), Color.parseColor("#CBD5E1"))
            }
        }

        fun styledButton(
            text: String,
            bgHex: String,
            fgHex: String = "#FFFFFF",
            topMarginDp: Int = 10,
            onClick: () -> Unit,
        ): Button {
            return Button(this).apply {
                this.text = text
                isAllCaps = false
                textSize = 14f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor(fgHex))
                gravity = Gravity.CENTER
                setPadding(dp(12), dp(10), dp(12), dp(10))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor(bgHex))
                    cornerRadius = dp(10).toFloat()
                }
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(topMarginDp) }
                setOnClickListener { onClick() }
            }
        }

        fun makeBadge(text: String, bgHex: String, fgHex: String): TextView {
            return TextView(this).apply {
                this.text = text
                textSize = 11.5f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor(fgHex))
                setPadding(dp(10), dp(4), dp(10), dp(4))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor(bgHex))
                    cornerRadius = dp(999).toFloat()
                }
            }
        }

        // 1. Error / Recovery Banner (hidden until an error state occurs)
        errorBannerCard = makeCard(bgHex = "#FEF2F2", strokeHex = "#FCA5A5").apply {
            visibility = View.GONE
        }
        val errorTopRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        errorBannerTitle = TextView(this).apply {
            textSize = 15f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#991B1B"))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val dismissBtn = Button(this).apply {
            text = "Dismiss"
            isAllCaps = false
            textSize = 11.5f
            setTextColor(Color.parseColor("#7F1D1D"))
            setBackgroundColor(Color.TRANSPARENT)
            setPadding(dp(6), dp(2), dp(6), dp(2))
            setOnClickListener { clearErrorBanner() }
        }
        errorTopRow.addView(errorBannerTitle)
        errorTopRow.addView(dismissBtn)

        errorBannerBody = TextView(this).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#7F1D1D"))
            setPadding(0, dp(6), 0, dp(10))
        }

        val errorActionRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        errorPrimaryBtn = Button(this).apply {
            isAllCaps = false
            textSize = 12.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            setPadding(dp(12), dp(8), dp(12), dp(8))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#DC2626"))
                cornerRadius = dp(8).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        errorSecondaryBtn = Button(this).apply {
            isAllCaps = false
            textSize = 12.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#7F1D1D"))
            setPadding(dp(12), dp(8), dp(12), dp(8))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#FEE2E2"))
                cornerRadius = dp(8).toFloat()
                setStroke(dp(1), Color.parseColor("#FCA5A5"))
            }
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        errorActionRow.addView(errorPrimaryBtn)
        errorActionRow.addView(errorSecondaryBtn)

        errorBannerCard.addView(errorTopRow)
        errorBannerCard.addView(errorBannerBody)
        errorBannerCard.addView(errorActionRow)

        // 2. Pocket Inbox & Live Takeover Card
        val inboxCard = makeCard()
        val inboxHeaderRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val inboxTitle = TextView(this).apply {
            text = "POCKET INBOX & TAKEOVER"
            textSize = 12f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#475569"))
            letterSpacing = 0.05f
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        waitingBadge = makeBadge("Not Paired", "#F1F5F9", "#475569")
        inboxHeaderRow.addView(inboxTitle)
        inboxHeaderRow.addView(waitingBadge)

        inboxSummaryText = TextView(this).apply {
            text = "Approve high-risk actions and perform live Chrome touch takeover directly from your phone."
            textSize = 13f
            setTextColor(Color.parseColor("#334155"))
            setPadding(0, dp(8), 0, dp(4))
        }

        val openPocketInboxBtn = styledButton("Open Pocket Inbox & Live Takeover", "#059669", topMarginDp = 8) {
            openPocketInboxWebView()
        }
        val openChromeBtn = styledButton("Open in Chrome", "#F1F5F9", "#0F172A", topMarginDp = 8) {
            openPocketInboxInChrome()
        }

        inboxCard.addView(inboxHeaderRow)
        inboxCard.addView(inboxSummaryText)
        inboxCard.addView(openPocketInboxBtn)
        inboxCard.addView(openChromeBtn)

        // 3. Pairing Card (QR Camera Primary + Inline Manual Fallback)
        val pairingCard = makeCard()
        pairingCard.addView(sectionHeader("HUB PAIRING"))

        val scanQrBtn = styledButton("Scan Pairing QR Code", "#4F46E5", topMarginDp = 2) {
            startQrPairingFlow()
        }

        val scanHint = TextView(this).apply {
            text = "Scan the QR printed by `opentiara start` (HTTPS / Tailscale Serve / loopback adb reverse)."
            textSize = 12f
            setTextColor(Color.parseColor("#64748B"))
            setPadding(0, dp(6), 0, dp(12))
        }

        val pairingDivider = View(this).apply {
            setBackgroundColor(Color.parseColor("#E2E8F0"))
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
        }

        manualDetailsTitle = TextView(this).apply {
            text = "Manual Pairing Details"
            textSize = 13.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#0F172A"))
            setPadding(0, dp(12), 0, dp(2))
        }

        hubInput = field(config.hubUrl, "https://<host>.ts.net or http://127.0.0.1:7742")
        tokenInput = field(config.pairToken, "Pairing Bearer Token", password = true)
        originInput = field(config.allowedOrigin, "Blank = auto-match active Hub challenge (or CSV origins)")

        val saveAndTestBtn = styledButton("Save Pairing & Test Connection", "#0F172A", topMarginDp = 12) {
            saveManualPairingAndTest()
        }

        pairingCard.addView(scanQrBtn)
        pairingCard.addView(scanHint)
        pairingCard.addView(pairingDivider)
        pairingCard.addView(manualDetailsTitle)
        pairingCard.addView(label("OpenTiara Hub URL (HTTPS or Loopback)"))
        pairingCard.addView(hubInput)
        pairingCard.addView(label("Pairing Token"))
        pairingCard.addView(tokenInput)
        pairingCard.addView(label("Optional Origin Allowlist (blank = dynamic matching)"))
        pairingCard.addView(originInput)
        pairingCard.addView(saveAndTestBtn)

        // 4. Status & Blind-OTP Controls Card
        val statusCard = makeCard()
        statusCard.addView(sectionHeader("BLIND-OTP & CONNECTION STATUS"))

        fun buildStatusRow(
            titleText: String,
            badgeView: TextView,
            buttonText: String,
            onAction: () -> Unit,
        ): LinearLayout {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(12), dp(10), dp(12), dp(10))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#F8FAFC"))
                    cornerRadius = dp(12).toFloat()
                    setStroke(dp(1), Color.parseColor("#E2E8F0"))
                }
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { bottomMargin = dp(10) }
            }
            val top = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            val nameView = TextView(this).apply {
                text = titleText
                textSize = 13.5f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor("#0F172A"))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            top.addView(nameView)
            top.addView(badgeView)

            val btn = Button(this).apply {
                text = buttonText
                isAllCaps = false
                textSize = 12.5f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor("#334155"))
                setPadding(dp(10), dp(6), dp(10), dp(6))
                background = GradientDrawable().apply {
                    setColor(Color.WHITE)
                    cornerRadius = dp(8).toFloat()
                    setStroke(dp(1), Color.parseColor("#CBD5E1"))
                }
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(8) }
                setOnClickListener { onAction() }
            }
            row.addView(top)
            row.addView(btn)
            return row
        }

        hubStatusBadge = makeBadge("Checking…", "#F1F5F9", "#475569")
        notifStatusBadge = makeBadge("Checking…", "#F1F5F9", "#475569")
        smsStatusBadge = makeBadge("Checking…", "#F1F5F9", "#475569")

        statusCard.addView(
            buildStatusRow("Hub Connection", hubStatusBadge, "Refresh Status") {
                refreshAllStatus(showRecoveryOnFailure = true)
            },
        )
        statusCard.addView(
            buildStatusRow("NotificationListener Blind-OTP", notifStatusBadge, "Grant Notification Access") {
                openNotificationListenerSettings()
            },
        )
        statusCard.addView(
            buildStatusRow("SMS Blind-OTP (RECEIVE_SMS)", smsStatusBadge, "Grant SMS / Restricted Settings") {
                requestOrOpenSmsPermission()
            },
        )

        relaySwitch = SwitchCompat(this).apply {
            text = "Enable Scoped Blind OTP Relay (Zero LLM Exposure)"
            isChecked = config.relayEnabled
            textSize = 13.5f
            setTextColor(Color.parseColor("#0F172A"))
            setPadding(0, dp(4), 0, dp(6))
            setOnCheckedChangeListener { _, isChecked ->
                if (suppressSwitchSave) return@setOnCheckedChangeListener
                val currentCfg = store.load()
                try {
                    store.save(currentCfg.copy(relayEnabled = isChecked))
                    statusFooterNote.text = if (isChecked) {
                        "Scoped Blind OTP relay enabled."
                    } else {
                        "Scoped Blind OTP relay paused."
                    }
                } catch (e: Exception) {
                    showErrorBanner(
                        RecoveryBannerState(
                            title = "Could Not Update Relay Setting",
                            message = e.message ?: "Validate Hub URL before enabling relay.",
                            primary = RecoveryAction("Manual Entry") { focusManualPairing() },
                        ),
                    )
                }
            }
        }

        statusFooterNote = TextView(this).apply {
            text = "Tokens are encrypted with Android Keystore AES-256-GCM. Zero plaintext OTPs logged."
            textSize = 12f
            setTextColor(Color.parseColor("#64748B"))
            setPadding(0, dp(4), 0, 0)
        }

        statusCard.addView(relaySwitch)
        statusCard.addView(statusFooterNote)

        column.addView(title)
        column.addView(subtitle)
        column.addView(errorBannerCard)
        column.addView(inboxCard)
        column.addView(pairingCard)
        column.addView(statusCard)
        rootScroll.addView(column)
        return rootScroll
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

    private fun handleScannedQr(rawQr: String?) {
        when (val parsed = PairingQrParser.parse(rawQr)) {
            is QrParseResult.Success -> {
                val cfg = store.load()
                val updated = CompanionConfig(
                    hubUrl = parsed.payload.hubUrl,
                    pairToken = parsed.payload.pairToken,
                    allowedOrigin = parsed.payload.allowedOrigin ?: cfg.allowedOrigin,
                    relayEnabled = true,
                )
                try {
                    store.save(updated)
                    syncInputsFromConfig(updated)
                    clearErrorBanner()
                    statusFooterNote.text = "QR paired securely via Android Keystore. Checking Hub…"
                    checkHubHealthAsync(updated, showRecoveryOnFailure = true)
                } catch (e: Exception) {
                    showErrorBanner(
                        RecoveryBannerState(
                            title = "Failed to Save QR Pairing",
                            message = e.message ?: "Unexpected storage error.",
                            primary = RecoveryAction("Scan Again") { startQrPairingFlow() },
                            secondary = RecoveryAction("Manual Entry") { focusManualPairing() },
                        ),
                    )
                }
            }

            is QrParseResult.Failure -> {
                when (parsed.code) {
                    QrErrorCode.INSECURE_HUB_URL -> showErrorBanner(
                        RecoveryBannerState(
                            title = "Cleartext Hub URL Rejected",
                            message = parsed.message,
                            primary = RecoveryAction("Use HTTPS / Loopback") {
                                hubInput.setText("https://")
                                focusManualPairing()
                            },
                            secondary = RecoveryAction("Scan Again") { startQrPairingFlow() },
                        ),
                    )

                    QrErrorCode.MISSING_PAIR_TOKEN -> showErrorBanner(
                        RecoveryBannerState(
                            title = "QR Missing Pairing Token",
                            message = parsed.message,
                            primary = RecoveryAction("Scan Again") { startQrPairingFlow() },
                            secondary = RecoveryAction("Manual Entry") { focusManualPairing() },
                        ),
                    )

                    QrErrorCode.INVALID_QR_FORMAT -> showErrorBanner(
                        RecoveryBannerState(
                            title = "Invalid Pairing QR Code",
                            message = parsed.message,
                            primary = RecoveryAction("Scan Again") { startQrPairingFlow() },
                            secondary = RecoveryAction("Manual Entry") { focusManualPairing() },
                        ),
                    )
                }
            }
        }
    }

    private fun saveManualPairingAndTest() {
        val rawHub = hubInput.text.toString()
        val rawToken = tokenInput.text.toString()
        val rawOrigin = originInput.text.toString()
        try {
            val updated = CompanionConfig(
                hubUrl = rawHub,
                pairToken = rawToken,
                allowedOrigin = rawOrigin,
                relayEnabled = relaySwitch.isChecked,
            )
            store.save(updated)
            val reloaded = store.load()
            syncInputsFromConfig(reloaded)
            if (reloaded.pairToken.isBlank()) {
                updateLocalStatusBadges()
                showErrorBanner(
                    RecoveryBannerState(
                        title = "Pairing Token Required",
                        message = "Enter the pairing token from `opentiara start` or scan the terminal QR code.",
                        primary = RecoveryAction("Scan Pairing QR") { startQrPairingFlow() },
                        secondary = RecoveryAction("Focus Token") { tokenInput.requestFocus() },
                    ),
                )
                return
            }
            clearErrorBanner()
            statusFooterNote.text = "Saved pairing securely in Android Keystore. Testing connection…"
            checkHubHealthAsync(reloaded, showRecoveryOnFailure = true)
        } catch (e: SecurityException) {
            showErrorBanner(
                RecoveryBannerState(
                    title = "Cleartext Hub URL Rejected",
                    message = e.message ?: "Use HTTPS (tailscale serve / Cloudflare Tunnel) or http://127.0.0.1.",
                    primary = RecoveryAction("Use HTTPS / Loopback") {
                        hubInput.setText("https://")
                        focusManualPairing()
                    },
                    secondary = RecoveryAction("Scan QR") { startQrPairingFlow() },
                ),
            )
        } catch (e: Exception) {
            showErrorBanner(
                RecoveryBannerState(
                    title = "Invalid Pairing Settings",
                    message = e.message ?: "Check Hub URL format and try again.",
                    primary = RecoveryAction("Fix Hub URL") { focusManualPairing() },
                    secondary = RecoveryAction("Scan QR") { startQrPairingFlow() },
                ),
            )
        }
    }

    private fun openPocketInboxWebView() {
        val cfg = store.load()
        try {
            val safeHub = OtpExtractor.validateHubUrl(cfg.hubUrl)
            if (cfg.pairToken.isBlank()) {
                showErrorBanner(
                    RecoveryBannerState(
                        title = "Not Paired Yet",
                        message = "Scan the pairing QR code or save your Hub URL and token before opening Pocket Inbox.",
                        primary = RecoveryAction("Scan Pairing QR") { startQrPairingFlow() },
                        secondary = RecoveryAction("Manual Entry") { focusManualPairing() },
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
            showErrorBanner(
                RecoveryBannerState(
                    title = "Invalid or Cleartext Hub URL",
                    message = e.message ?: "Use HTTPS or http://127.0.0.1.",
                    primary = RecoveryAction("Use HTTPS / Loopback") { focusManualPairing() },
                ),
            )
        }
    }

    private fun openPocketInboxInChrome() {
        val cfg = store.load()
        if (cfg.pairToken.isBlank()) {
            showErrorBanner(
                RecoveryBannerState(
                    title = "Not Paired Yet",
                    message = "Save a valid pairing token or scan a QR code before opening Pocket Inbox.",
                    primary = RecoveryAction("Scan Pairing QR") { startQrPairingFlow() },
                    secondary = RecoveryAction("Manual Entry") { focusManualPairing() },
                ),
            )
            return
        }
        val safeHub = try {
            OtpExtractor.validateHubUrl(cfg.hubUrl)
        } catch (e: Exception) {
            showErrorBanner(
                RecoveryBannerState(
                    title = "Invalid or Cleartext Hub URL",
                    message = e.message ?: "Use HTTPS or http://127.0.0.1.",
                    primary = RecoveryAction("Use HTTPS / Loopback") { focusManualPairing() },
                ),
            )
            return
        }
        val uri = Uri.parse("$safeHub/?pair=${Uri.encode(cfg.pairToken)}")
        val chromeIntent = Intent(Intent.ACTION_VIEW, uri).apply {
            setPackage("com.android.chrome")
        }
        try {
            startActivity(chromeIntent)
        } catch (_: ActivityNotFoundException) {
            startActivity(Intent(Intent.ACTION_VIEW, uri))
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
            updateLocalStatusBadges()
            statusFooterNote.text = "SMS Blind-OTP permission is already granted."
            return
        }
        if (!smsPermissionAttempted || shouldShowRequestPermissionRationale(Manifest.permission.RECEIVE_SMS)) {
            smsPermissionAttempted = true
            smsPermissionLauncher.launch(Manifest.permission.RECEIVE_SMS)
        } else {
            showErrorBanner(
                RecoveryBannerState(
                    title = "Android 15/16 Restricted Settings",
                    message = "Open App Info -> tap ⋮ (top right) -> 'Allow restricted settings', then grant SMS permission (or enable NotificationListener Blind-OTP).",
                    primary = RecoveryAction("Open App Info") { openAppSettings() },
                    secondary = RecoveryAction("Notification Access") { openNotificationListenerSettings() },
                ),
            )
            openAppSettings()
        }
    }

    private fun openAppSettings() {
        val appInfo = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
        }
        startActivity(appInfo)
    }

    private fun focusManualPairing() {
        rootScroll.post {
            rootScroll.smoothScrollTo(0, manualDetailsTitle.top)
            hubInput.requestFocus()
        }
    }

    private fun refreshAllStatus(showRecoveryOnFailure: Boolean = false) {
        updateLocalStatusBadges()
        val cfg = store.load()
        checkHubHealthAsync(cfg, showRecoveryOnFailure)
    }

    @SuppressLint("SetTextI18n")
    private fun updateLocalStatusBadges() {
        val cfg = store.load()

        // NotificationListener badge
        val notifGranted = BlindNotificationListenerService.isPermissionGranted(this)
        val notifConnected = BlindNotificationListenerService.isConnected
        when {
            notifGranted && notifConnected -> setBadgeStyle(notifStatusBadge, "Connected", "#DCFCE7", "#166534")
            notifGranted -> setBadgeStyle(notifStatusBadge, "Enabled (Connecting…)", "#FEF3C7", "#92400E")
            else -> setBadgeStyle(notifStatusBadge, "Permission Needed", "#FEF3C7", "#92400E")
        }

        // SMS permission badge
        val hasSmsPerm = checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED
        if (hasSmsPerm) {
            setBadgeStyle(smsStatusBadge, "Granted", "#DCFCE7", "#166534")
        } else {
            setBadgeStyle(smsStatusBadge, "Restricted / Denied", "#FEE2E2", "#991B1B")
        }

        // Hub badge default if not paired
        if (cfg.pairToken.isBlank()) {
            setBadgeStyle(hubStatusBadge, "Not Paired", "#F1F5F9", "#475569")
            setBadgeStyle(waitingBadge, "Not Paired", "#F1F5F9", "#475569")
            inboxSummaryText.text = "Pair with an OpenTiara Hub to monitor approvals, OTP requests, and live Chrome takeovers."
        }
    }

    @SuppressLint("SetTextI18n")
    private fun checkHubHealthAsync(cfg: CompanionConfig, showRecoveryOnFailure: Boolean) {
        if (cfg.pairToken.isBlank()) {
            updateLocalStatusBadges()
            return
        }
        setBadgeStyle(hubStatusBadge, "Checking…", "#EEF2FF", "#4338CA")
        networkExecutor.execute {
            val res = BlindOtpClient.checkHealth(cfg.hubUrl, cfg.pairToken)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                lastHubStatus = res
                applyHubStatusUi(cfg, res, showRecoveryOnFailure)
            }
        }
    }

    @SuppressLint("SetTextI18n")
    private fun applyHubStatusUi(
        cfg: CompanionConfig,
        res: HubStatusResult,
        showRecoveryOnFailure: Boolean,
    ) {
        if (res.connected) {
            val hubLabel = if (res.waitingCount > 0) {
                "Connected (${res.waitingCount} waiting)"
            } else {
                "Connected"
            }
            setBadgeStyle(hubStatusBadge, hubLabel, "#DCFCE7", "#166534")

            if (res.waitingCount > 0) {
                setBadgeStyle(waitingBadge, "${res.waitingCount} waiting", "#FEF3C7", "#92400E")
                inboxSummaryText.text = "Waiting for your decision: ${res.pendingSummary ?: "${res.waitingCount} pending"}. Tap below to review or take over Chrome."
            } else {
                setBadgeStyle(waitingBadge, "0 waiting", "#DCFCE7", "#166534")
                inboxSummaryText.text = "Connected to Hub. No pending handoffs right now — open Pocket Inbox anytime."
            }
            statusFooterNote.text = "Connected to ${cfg.hubUrl} · Keystore AES-256-GCM active."
            return
        }

        setBadgeStyle(waitingBadge, "Offline", "#FEE2E2", "#991B1B")
        when (res.errorCode) {
            "UNAUTHORIZED" -> {
                setBadgeStyle(hubStatusBadge, "Auth Rejected (401)", "#FEE2E2", "#991B1B")
                if (showRecoveryOnFailure) {
                    showErrorBanner(
                        RecoveryBannerState(
                            title = "Pairing Token Rejected (401)",
                            message = "The Hub rotated or rejected your pairing token. Re-scan the latest terminal QR code or update the token.",
                            primary = RecoveryAction("Re-scan QR") { startQrPairingFlow() },
                            secondary = RecoveryAction("Update Token") {
                                focusManualPairing()
                                tokenInput.requestFocus()
                            },
                        ),
                    )
                }
            }

            "RATE_LIMITED" -> {
                setBadgeStyle(hubStatusBadge, "Rate Limited (429)", "#FEE2E2", "#991B1B")
                if (showRecoveryOnFailure) {
                    showErrorBanner(
                        RecoveryBannerState(
                            title = "Too Many Pairing Attempts (429)",
                            message = "Wait 60 seconds before retrying, or re-scan the active terminal QR code.",
                            primary = RecoveryAction("Re-scan QR") { startQrPairingFlow() },
                            secondary = RecoveryAction("Retry") { refreshAllStatus(showRecoveryOnFailure = true) },
                        ),
                    )
                }
            }

            "INSECURE_HUB_URL", "INVALID_HUB_URL" -> {
                setBadgeStyle(hubStatusBadge, "Invalid URL", "#FEE2E2", "#991B1B")
                if (showRecoveryOnFailure) {
                    showErrorBanner(
                        RecoveryBannerState(
                            title = "Cleartext / Invalid Hub URL",
                            message = "Android blocks cleartext HTTP for non-loopback hosts. Use https:// (tailscale serve / Cloudflare Tunnel) or http://127.0.0.1.",
                            primary = RecoveryAction("Use HTTPS / Loopback") { focusManualPairing() },
                        ),
                    )
                }
            }

            "TLS_ERROR" -> {
                setBadgeStyle(hubStatusBadge, "TLS Error", "#FEE2E2", "#991B1B")
                if (showRecoveryOnFailure) {
                    showErrorBanner(
                        RecoveryBannerState(
                            title = "TLS Certificate Error",
                            message = "Could not verify the HTTPS certificate for ${cfg.hubUrl}. Check `tailscale serve` or Cloudflare Tunnel TLS.",
                            primary = RecoveryAction("Retry") { refreshAllStatus(showRecoveryOnFailure = true) },
                            secondary = RecoveryAction("Check Hub URL") { focusManualPairing() },
                        ),
                    )
                }
            }

            else -> {
                setBadgeStyle(hubStatusBadge, "Unreachable", "#FEE2E2", "#991B1B")
                if (showRecoveryOnFailure) {
                    showErrorBanner(
                        RecoveryBannerState(
                            title = "Hub Unreachable",
                            message = "Could not reach ${cfg.hubUrl}. Verify `opentiara start` is running (and `adb reverse` is active for 127.0.0.1).",
                            primary = RecoveryAction("Retry") { refreshAllStatus(showRecoveryOnFailure = true) },
                            secondary = RecoveryAction("Check Hub URL") { focusManualPairing() },
                        ),
                    )
                }
            }
        }
    }

    private fun syncInputsFromConfig(cfg: CompanionConfig) {
        hubInput.setText(cfg.hubUrl)
        tokenInput.setText(cfg.pairToken)
        originInput.setText(cfg.allowedOrigin)
        suppressSwitchSave = true
        relaySwitch.isChecked = cfg.relayEnabled
        suppressSwitchSave = false
    }

    private fun setBadgeStyle(badge: TextView, label: String, bgHex: String, fgHex: String) {
        badge.text = label
        badge.setTextColor(Color.parseColor(fgHex))
        (badge.background as? GradientDrawable)?.setColor(Color.parseColor(bgHex))
    }

    private fun showErrorBanner(state: RecoveryBannerState) {
        errorBannerTitle.text = state.title
        errorBannerBody.text = state.message
        errorPrimaryBtn.text = state.primary.label
        errorPrimaryBtn.setOnClickListener { state.primary.onClick() }
        if (state.secondary != null) {
            errorSecondaryBtn.visibility = View.VISIBLE
            errorSecondaryBtn.text = state.secondary.label
            errorSecondaryBtn.setOnClickListener { state.secondary.onClick() }
        } else {
            errorSecondaryBtn.visibility = View.GONE
        }
        errorBannerCard.visibility = View.VISIBLE
        rootScroll.post { rootScroll.smoothScrollTo(0, 0) }
    }

    private fun clearErrorBanner() {
        errorBannerCard.visibility = View.GONE
    }
}
