package dev.opentiara.companion

import android.Manifest
import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.InputType
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ImageView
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

    private enum class ActiveTab {
        INBOX,
        PAIR_AND_SHIELD,
    }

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

    // Warm Editorial Linen Palette (aligned with opentiara-hero-banner.png & opentiara-architecture.png)
    private val cCanvas = Color.parseColor("#F4F2EC")
    private val cSurface = Color.parseColor("#FFFFFF")
    private val cSubtle = Color.parseColor("#FAF8F4")
    private val cTrack = Color.parseColor("#EAE6DE")
    private val cBorder = Color.parseColor("#E2DDD3")
    private val cBorderStrong = Color.parseColor("#D1CBC0")
    private val cInk = Color.parseColor("#151513")
    private val cMuted = Color.parseColor("#6B665D")
    private val cObsidian = Color.parseColor("#141413")
    private val cAmber = Color.parseColor("#D97706")
    private val cAmberInk = Color.parseColor("#B45309")
    private val cAmberBg = Color.parseColor("#FEF8EC")
    private val cAmberBorder = Color.parseColor("#F3D39C")
    private val cEmerald = Color.parseColor("#15803D")
    private val cEmeraldBg = Color.parseColor("#ECFDF3")
    private val cEmeraldBorder = Color.parseColor("#BBF7D0")
    private val cCrimson = Color.parseColor("#B91C1C")
    private val cCrimsonBg = Color.parseColor("#FEF2F2")
    private val cCrimsonBorder = Color.parseColor("#FECACA")

    private lateinit var store: OtpConfigStore
    private val approvalSigner: ApprovalSigner by lazy { AndroidKeyStoreApprovalSigner() }
    @Volatile
    private var registeredKeyHubUrl: String? = null
    private lateinit var rootScroll: ScrollView
    private var activeTab = ActiveTab.INBOX

    // Floating Header views
    private lateinit var brandStatusDot: View
    private lateinit var headerRightPill: TextView

    // Segmented Tab views
    private lateinit var tabInboxBtn: TextView
    private lateinit var tabShieldBtn: TextView
    private lateinit var inboxTabContent: LinearLayout
    private lateinit var shieldTabContent: LinearLayout

    // Error / Recovery Banner views
    private lateinit var errorBannerCard: LinearLayout
    private lateinit var errorBannerTitle: TextView
    private lateinit var errorBannerBody: TextView
    private lateinit var errorPrimaryBtn: Button
    private lateinit var errorSecondaryBtn: Button

    // Live Native Inbox views
    private lateinit var activeHandoffsContainer: LinearLayout
    private lateinit var commandDeckCard: LinearLayout
    private lateinit var compactDeckBar: LinearLayout
    private lateinit var receiptsContainer: LinearLayout
    private lateinit var inboxSummaryText: TextView

    // Pair & Shield views
    private lateinit var hubInput: EditText
    private lateinit var tokenInput: EditText
    private lateinit var originInput: EditText
    private lateinit var manualDetailsTitle: TextView
    private lateinit var manualFieldsWrap: LinearLayout
    private lateinit var hubStatusBadge: TextView
    private lateinit var notifStatusBadge: TextView
    private lateinit var smsStatusBadge: TextView
    private lateinit var relaySwitch: SwitchCompat
    private lateinit var statusFooterNote: TextView

    private val networkExecutor = Executors.newSingleThreadExecutor()
    private val pollHandler = Handler(Looper.getMainLooper())
    private var lastHubStatus: HubStatusResult? = null
    private var lastRenderedTicketSignature: String = ""
    private var smsPermissionAttempted = false
    private var suppressSwitchSave = false

    private val pollRunnable = object : Runnable {
        override fun run() {
            val cfg = store.load()
            if (cfg.pairToken.isNotBlank()) {
                checkHubHealthAsync(cfg, showRecoveryOnFailure = false)
            }
            pollHandler.postDelayed(this, POLL_INTERVAL_MS)
        }
    }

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
                    message = "Camera access is required to scan the terminal QR code. Grant Camera in App Settings or enter pairing details manually.",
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
                    message = "On Android 13–17 sideloaded APKs, open App Info -> ⋮ menu -> 'Allow restricted settings', then enable SMS permission (or use NotificationListener Blind-OTP).",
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
        val basePadH = dp(16)
        val basePadTop = dp(10)
        val basePadBottom = dp(44)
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

        selectTab(ActiveTab.INBOX)
        refreshAllStatus()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (applyDebugE2eIntentExtras(intent)) {
            val updated = store.load()
            syncInputsFromConfig(updated)
            selectTab(ActiveTab.INBOX)
            refreshAllStatus()
        }
    }

    override fun onResume() {
        super.onResume()
        updateLocalStatusBadges()
        pollHandler.removeCallbacks(pollRunnable)
        pollHandler.post(pollRunnable)
    }

    override fun onPause() {
        pollHandler.removeCallbacks(pollRunnable)
        super.onPause()
    }

    override fun onDestroy() {
        pollHandler.removeCallbacks(pollRunnable)
        networkExecutor.shutdownNow()
        super.onDestroy()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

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

    private fun buildUi(config: CompanionConfig): ScrollView {
        rootScroll = ScrollView(this).apply {
            setBackgroundColor(cCanvas)
            isFillViewport = true
        }

        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(20), dp(16), dp(28))
        }

        // 1. OpenCrown-Style Floating Header (`=` + Brand Pill + Live Waiting Pill)
        column.addView(buildFloatingHeader())

        // 2. Warm-Stone Segmented Mode Track (`Inbox` | `Pair & Shield`)
        column.addView(buildSegmentedTabs())

        // 3. Actionable Error / Recovery Banner (hidden until an error state occurs)
        column.addView(buildErrorBanner())

        // 4. Tab 1: Inbox (Command-first Live Handoffs + Pocket Deck + Zero-Leak Receipts)
        inboxTabContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        activeHandoffsContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        inboxTabContent.addView(activeHandoffsContainer)
        commandDeckCard = buildCommandDeckCard()
        inboxTabContent.addView(commandDeckCard)
        compactDeckBar = buildCompactDeckBar()
        inboxTabContent.addView(compactDeckBar)
        receiptsContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        inboxTabContent.addView(receiptsContainer)

        // 5. Tab 2: Pair & Shield (QR Pairing + Manual Fallback + Keystore & Blind-OTP Controls)
        shieldTabContent = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        shieldTabContent.addView(buildPairingCard(config))
        shieldTabContent.addView(buildShieldStatusCard(config))

        column.addView(inboxTabContent)
        column.addView(shieldTabContent)

        rootScroll.addView(column)
        return rootScroll
    }

    private fun buildFloatingHeader(): LinearLayout {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(12) }
        }

        // Left: OpenCrown-style `=` circular surface button -> toggles Pair & Shield
        val menuBtn = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            contentDescription = "Pair and Shield Settings"
            layoutParams = LinearLayout.LayoutParams(dp(40), dp(40))
            background = GradientDrawable().apply {
                setColor(cSurface)
                shape = GradientDrawable.OVAL
                setStroke(dp(1), cBorder)
            }
            val bar1 = View(this@MainActivity).apply {
                setBackgroundColor(cInk)
                layoutParams = LinearLayout.LayoutParams(dp(15), dp(2)).apply { bottomMargin = dp(4) }
            }
            val bar2 = View(this@MainActivity).apply {
                setBackgroundColor(cInk)
                layoutParams = LinearLayout.LayoutParams(dp(15), dp(2))
            }
            addView(bar1)
            addView(bar2)
            setOnClickListener {
                selectTab(if (activeTab == ActiveTab.INBOX) ActiveTab.PAIR_AND_SHIELD else ActiveTab.INBOX)
            }
        }

        // Center: OpenTiara Mascot Brand Pill
        val brandWrap = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(8)
                marginEnd = dp(8)
            }
        }

        val brandPill = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(8), dp(6), dp(12), dp(6))
            background = GradientDrawable().apply {
                setColor(cSurface)
                cornerRadius = dp(999).toFloat()
                setStroke(dp(1), cBorder)
            }
            setOnClickListener { selectTab(ActiveTab.INBOX) }
        }

        val brandIcon = ImageView(this).apply {
            setImageResource(R.drawable.ic_opentiara_brand)
            scaleType = ImageView.ScaleType.CENTER_CROP
            layoutParams = LinearLayout.LayoutParams(dp(24), dp(24)).apply { marginEnd = dp(7) }
        }

        val brandName = TextView(this).apply {
            text = "OpenTiara"
            textSize = 14.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(cInk)
            maxLines = 1
        }

        brandStatusDot = View(this).apply {
            layoutParams = LinearLayout.LayoutParams(dp(7), dp(7)).apply {
                marginStart = dp(6)
                marginEnd = dp(5)
            }
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(cMuted)
            }
        }

        val versionTag = TextView(this).apply {
            text = "v0.3"
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(cMuted)
            maxLines = 1
        }

        brandPill.addView(brandIcon)
        brandPill.addView(brandName)
        brandPill.addView(brandStatusDot)
        brandPill.addView(versionTag)
        brandWrap.addView(brandPill)

        // Right: Live Waiting / Latency Status Pill
        headerRightPill = TextView(this).apply {
            text = "Pair"
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
            setTextColor(cMuted)
            gravity = Gravity.CENTER
            setPadding(dp(11), dp(8), dp(11), dp(8))
            maxLines = 1
            background = GradientDrawable().apply {
                setColor(cSurface)
                cornerRadius = dp(999).toFloat()
                setStroke(dp(1), cBorder)
            }
            setOnClickListener {
                val cfg = store.load()
                if (cfg.pairToken.isBlank()) {
                    selectTab(ActiveTab.PAIR_AND_SHIELD)
                } else {
                    refreshAllStatus(showRecoveryOnFailure = true)
                }
            }
        }

        row.addView(menuBtn)
        row.addView(brandWrap)
        row.addView(headerRightPill)
        return row
    }

    private fun buildSegmentedTabs(): LinearLayout {
        val track = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dp(3), dp(3), dp(3), dp(3))
            background = GradientDrawable().apply {
                setColor(cTrack)
                cornerRadius = dp(12).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(14) }
        }

        fun makeTab(label: String, tab: ActiveTab): TextView = TextView(this).apply {
            text = label
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setPadding(dp(10), dp(9), dp(10), dp(9))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            setOnClickListener { selectTab(tab) }
        }

        tabInboxBtn = makeTab("Pocket Inbox", ActiveTab.INBOX)
        tabShieldBtn = makeTab("Pair & Shield", ActiveTab.PAIR_AND_SHIELD)
        track.addView(tabInboxBtn)
        track.addView(tabShieldBtn)
        return track
    }

    private fun selectTab(tab: ActiveTab) {
        activeTab = tab
        val isInbox = tab == ActiveTab.INBOX
        inboxTabContent.visibility = if (isInbox) View.VISIBLE else View.GONE
        shieldTabContent.visibility = if (isInbox) View.GONE else View.VISIBLE

        styleTabButton(tabInboxBtn, active = isInbox)
        styleTabButton(tabShieldBtn, active = !isInbox)
    }

    private fun styleTabButton(view: TextView, active: Boolean) {
        if (active) {
            view.setTextColor(cInk)
            view.background = GradientDrawable().apply {
                setColor(cSurface)
                cornerRadius = dp(9).toFloat()
                setStroke(dp(1), cBorder)
            }
        } else {
            view.setTextColor(cMuted)
            view.background = null
        }
    }

    private fun makeCard(bgColor: Int = cSurface, strokeColor: Int = cBorder): LinearLayout {
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(16), dp(16), dp(16))
            background = GradientDrawable().apply {
                setColor(bgColor)
                cornerRadius = dp(16).toFloat()
                setStroke(dp(1), strokeColor)
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(12) }
        }
    }

    private fun makeAccentCard(accentColor: Int, topAccent: Boolean): Pair<LinearLayout, LinearLayout> {
        val outer = LinearLayout(this).apply {
            orientation = if (topAccent) LinearLayout.VERTICAL else LinearLayout.HORIZONTAL
            background = GradientDrawable().apply {
                setColor(cSurface)
                cornerRadius = dp(16).toFloat()
                setStroke(dp(1), cBorder)
            }
            clipToOutline = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(12) }
        }

        val strip = View(this).apply {
            setBackgroundColor(accentColor)
            layoutParams = if (topAccent) {
                LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(3))
            } else {
                LinearLayout.LayoutParams(dp(4), LinearLayout.LayoutParams.MATCH_PARENT)
            }
        }

        val inner = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            layoutParams = if (topAccent) {
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                )
            } else {
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
        }

        outer.addView(strip)
        outer.addView(inner)
        return outer to inner
    }

    private fun sectionHeader(text: String) = TextView(this).apply {
        this.text = text
        textSize = 11f
        typeface = Typeface.MONOSPACE
        setTextColor(cMuted)
        letterSpacing = 0.06f
        setPadding(0, 0, 0, dp(8))
    }

    private fun label(text: String) = TextView(this).apply {
        this.text = text
        textSize = 12f
        typeface = Typeface.DEFAULT_BOLD
        setTextColor(cInk)
        setPadding(0, dp(10), 0, dp(4))
    }

    private fun field(value: String, hint: String, password: Boolean = false) = EditText(this).apply {
        setText(value)
        this.hint = hint
        textSize = 14f
        setTextColor(cInk)
        setHintTextColor(Color.parseColor("#9C968B"))
        setPadding(dp(12), dp(10), dp(12), dp(10))
        inputType = if (password) {
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        } else {
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
        }
        background = GradientDrawable().apply {
            setColor(cSubtle)
            cornerRadius = dp(10).toFloat()
            setStroke(dp(1), cBorderStrong)
        }
    }

    private fun primaryButton(text: String, topMarginDp: Int = 10, onClick: () -> Unit): Button {
        return Button(this).apply {
            this.text = text
            isAllCaps = false
            textSize = 13.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            minHeight = dp(44)
            minimumHeight = dp(44)
            setPadding(dp(14), dp(10), dp(14), dp(10))
            background = GradientDrawable().apply {
                setColor(cObsidian)
                cornerRadius = dp(10).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(topMarginDp) }
            setOnClickListener { onClick() }
        }
    }

    private fun outlinedButton(text: String, fgColor: Int = cInk, strokeColor: Int = cBorderStrong, bgColor: Int = cSurface, onClick: () -> Unit): Button {
        return Button(this).apply {
            this.text = text
            isAllCaps = false
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(fgColor)
            gravity = Gravity.CENTER
            minHeight = dp(42)
            minimumHeight = dp(42)
            setPadding(dp(12), dp(8), dp(12), dp(8))
            background = GradientDrawable().apply {
                setColor(bgColor)
                cornerRadius = dp(10).toFloat()
                setStroke(dp(1), strokeColor)
            }
            setOnClickListener { onClick() }
        }
    }

    private fun makeBadge(text: String, bgColor: Int, fgColor: Int, strokeColor: Int = Color.TRANSPARENT): TextView {
        return TextView(this).apply {
            this.text = text
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(fgColor)
            setPadding(dp(9), dp(4), dp(9), dp(4))
            background = GradientDrawable().apply {
                setColor(bgColor)
                cornerRadius = dp(999).toFloat()
                if (strokeColor != Color.TRANSPARENT) setStroke(dp(1), strokeColor)
            }
        }
    }

    private fun addKvRow(parent: LinearLayout, key: String, value: String, valueColor: Int = cInk) {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(3), 0, dp(3))
        }
        val kView = TextView(this).apply {
            text = key
            textSize = 12.5f
            setTextColor(cMuted)
            layoutParams = LinearLayout.LayoutParams(dp(84), LinearLayout.LayoutParams.WRAP_CONTENT)
        }
        val vView = TextView(this).apply {
            text = value
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(valueColor)
            gravity = Gravity.END
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.MIDDLE
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        row.addView(kView)
        row.addView(vView)
        parent.addView(row)
    }

    private fun buildErrorBanner(): LinearLayout {
        errorBannerCard = makeCard(bgColor = cCrimsonBg, strokeColor = cCrimsonBorder).apply {
            visibility = View.GONE
        }
        val errorTopRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        errorBannerTitle = TextView(this).apply {
            textSize = 14.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(cCrimson)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val dismissBtn = Button(this).apply {
            text = "Dismiss"
            isAllCaps = false
            textSize = 11.5f
            setTextColor(cCrimson)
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
                setColor(cCrimson)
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
            setTextColor(cCrimson)
            setPadding(dp(12), dp(8), dp(12), dp(8))
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                cornerRadius = dp(8).toFloat()
                setStroke(dp(1), cCrimsonBorder)
            }
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        errorActionRow.addView(errorPrimaryBtn)
        errorActionRow.addView(errorSecondaryBtn)

        errorBannerCard.addView(errorTopRow)
        errorBannerCard.addView(errorBannerBody)
        errorBannerCard.addView(errorActionRow)
        return errorBannerCard
    }

    private fun buildCommandDeckCard(): LinearLayout {
        val card = makeCard()
        card.addView(sectionHeader("YOUR POCKET · LAST 10%"))

        val headline = TextView(this).apply {
            text = "AI handles 90%.\nYour phone handles the last 10%."
            textSize = 20f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(cInk)
            setLineSpacing(dp(2).toFloat(), 1.0f)
        }
        val accentUnderline = View(this).apply {
            setBackgroundColor(cAmber)
            layoutParams = LinearLayout.LayoutParams(dp(48), dp(3)).apply {
                topMargin = dp(6)
                bottomMargin = dp(10)
            }
        }

        inboxSummaryText = TextView(this).apply {
            text = "Checking Hub connection… Blind SMS OTP, 5s live Chrome takeover, and hardcoded human approvals."
            textSize = 13f
            setTextColor(cMuted)
            setPadding(0, 0, 0, dp(10))
        }

        val chipRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(12) }
        }
        listOf("0 B to LLM", "AES-256-GCM", "Hardware P-256").forEachIndexed { idx, txt ->
            val chip = makeBadge(txt, cSubtle, cMuted, cBorder).apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { if (idx > 0) marginStart = dp(6) }
            }
            chipRow.addView(chip)
        }

        // Compact 3-CUJ Showcase Strip (makes the product immediately understandable when idle)
        val cujList = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { bottomMargin = dp(12) }
        }
        listOf(
            Triple("01 · BLIND SMS OTP", "Auto-fills 2FA codes straight into Chrome · 0 B to LLM", cEmerald),
            Triple("02 · PAUSED_FOR_HUMAN", "Freezes payments & logins for hardware-signed tap", cAmberInk),
            Triple("03 · 5S LIVE TAKEOVER", "Streams live Chrome tab for CAPTCHAs & slot picks", cInk),
        ).forEachIndexed { idx, (kicker, desc, accent) ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(11), dp(8), dp(11), dp(8))
                background = GradientDrawable().apply {
                    setColor(cSubtle)
                    cornerRadius = dp(10).toFloat()
                    setStroke(dp(1), cBorder)
                }
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { if (idx > 0) topMargin = dp(6) }
            }
            val k = TextView(this).apply {
                text = kicker
                textSize = 10.5f
                typeface = Typeface.MONOSPACE
                setTextColor(accent)
            }
            val d = TextView(this).apply {
                text = desc
                textSize = 12f
                setTextColor(cInk)
                setPadding(0, dp(2), 0, 0)
            }
            row.addView(k)
            row.addView(d)
            cujList.addView(row)
        }

        val openPocketInboxBtn = primaryButton("Open Pocket Inbox & Live Takeover", topMarginDp = 0) {
            openPocketInboxWebView()
        }

        val secondaryRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) }
        }
        val quickScanBtn = outlinedButton("Scan QR", onClick = { startQrPairingFlow() }).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        val openChromeBtn = outlinedButton("Open in Chrome", onClick = { openPocketInboxInChrome() }).apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        secondaryRow.addView(quickScanBtn)
        secondaryRow.addView(openChromeBtn)

        card.addView(headline)
        card.addView(accentUnderline)
        card.addView(inboxSummaryText)
        card.addView(chipRow)
        card.addView(cujList)
        card.addView(openPocketInboxBtn)
        card.addView(secondaryRow)
        return card
    }

    private fun buildCompactDeckBar(): LinearLayout {
        val card = makeCard().apply {
            visibility = View.GONE
            setPadding(dp(12), dp(12), dp(12), dp(12))
        }
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val openBtn = outlinedButton("Open Pocket Inbox & Live Takeover") {
            openPocketInboxWebView()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.4f).apply {
                marginEnd = dp(8)
            }
        }
        val scanBtn = outlinedButton("Scan QR") {
            startQrPairingFlow()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.7f)
        }
        row.addView(openBtn)
        row.addView(scanBtn)
        card.addView(row)
        return card
    }

    private fun buildPairingCard(config: CompanionConfig): LinearLayout {
        val pairingCard = makeCard()
        pairingCard.addView(sectionHeader("HUB PAIRING · E2E TUNNEL"))

        val scanQrBtn = primaryButton("Scan Pairing QR Code", topMarginDp = 2) {
            startQrPairingFlow()
        }

        val scanHint = TextView(this).apply {
            text = "Scan the QR printed by `opentiara start` (HTTPS / Tailscale Serve / loopback adb reverse)."
            textSize = 12f
            setTextColor(cMuted)
            setPadding(0, dp(6), 0, dp(12))
        }

        val pairingDivider = View(this).apply {
            setBackgroundColor(cBorder)
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
        }

        val pairedAlready = config.pairToken.isNotBlank()
        manualDetailsTitle = TextView(this).apply {
            text = if (pairedAlready) "Manual Pairing Details ▸" else "Manual Pairing Details ▾"
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(cInk)
            setPadding(0, dp(12), 0, dp(4))
            setOnClickListener {
                val expanded = manualFieldsWrap.visibility == View.VISIBLE
                manualFieldsWrap.visibility = if (expanded) View.GONE else View.VISIBLE
                text = if (expanded) "Manual Pairing Details ▸" else "Manual Pairing Details ▾"
            }
        }

        hubInput = field(config.hubUrl, "https://<host>.ts.net or http://127.0.0.1:7742")
        tokenInput = field(config.pairToken, "Pairing Bearer Token", password = true)
        originInput = field(config.allowedOrigin, "Blank = auto-match active Hub challenge (or CSV origins)")

        val saveAndTestBtn = primaryButton("Save Pairing & Test Connection", topMarginDp = 12) {
            saveManualPairingAndTest()
        }

        manualFieldsWrap = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            visibility = if (pairedAlready) View.GONE else View.VISIBLE
        }
        manualFieldsWrap.addView(label("OpenTiara Hub URL (HTTPS or Loopback)"))
        manualFieldsWrap.addView(hubInput)
        manualFieldsWrap.addView(label("Pairing Token"))
        manualFieldsWrap.addView(tokenInput)
        manualFieldsWrap.addView(label("Optional Origin Allowlist (blank = dynamic matching)"))
        manualFieldsWrap.addView(originInput)
        manualFieldsWrap.addView(saveAndTestBtn)

        pairingCard.addView(scanQrBtn)
        pairingCard.addView(scanHint)
        pairingCard.addView(pairingDivider)
        pairingCard.addView(manualDetailsTitle)
        pairingCard.addView(manualFieldsWrap)
        return pairingCard
    }

    private fun buildShieldStatusCard(config: CompanionConfig): LinearLayout {
        val statusCard = makeCard()
        statusCard.addView(sectionHeader("TRUST BOUNDARY & BLIND-OTP SHIELD"))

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
                    setColor(cSubtle)
                    cornerRadius = dp(12).toFloat()
                    setStroke(dp(1), cBorder)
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
                textSize = 13f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(cInk)
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            top.addView(nameView)
            top.addView(badgeView)

            val btn = outlinedButton(buttonText, onClick = onAction).apply {
                textSize = 12f
                minHeight = dp(36)
                minimumHeight = dp(36)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(8) }
            }
            row.addView(top)
            row.addView(btn)
            return row
        }

        hubStatusBadge = makeBadge("Checking…", cSubtle, cMuted, cBorder)
        notifStatusBadge = makeBadge("Checking…", cSubtle, cMuted, cBorder)
        smsStatusBadge = makeBadge("Checking…", cSubtle, cMuted, cBorder)

        statusCard.addView(
            buildStatusRow("Hub Connection", hubStatusBadge, "Refresh Hub Status") {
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
            text = "Enable Scoped Blind OTP Relay (0 B to LLM)"
            isChecked = config.relayEnabled
            textSize = 13f
            setTextColor(cInk)
            setPadding(0, dp(4), 0, dp(8))
            setOnCheckedChangeListener { _, isChecked ->
                if (suppressSwitchSave) return@setOnCheckedChangeListener
                val currentCfg = store.load()
                try {
                    store.save(currentCfg.copy(relayEnabled = isChecked))
                    statusFooterNote.text = if (isChecked) {
                        "Scoped Blind OTP relay enabled (dynamic origin matching + PII stripping)."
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

        val killSwitchBtn = outlinedButton(
            text = "Kill Switch — Halt All Active Agents",
            fgColor = cCrimson,
            strokeColor = cCrimsonBorder,
            bgColor = cCrimsonBg,
        ) {
            triggerKillAll()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(4); bottomMargin = dp(8) }
        }

        statusFooterNote = TextView(this).apply {
            text = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) · Keystore AES-256-GCM · 0 B telemetry."
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
            setTextColor(cMuted)
        }

        statusCard.addView(relaySwitch)
        statusCard.addView(killSwitchBtn)
        statusCard.addView(statusFooterNote)
        return statusCard
    }

    private fun renderLiveTickets(tickets: List<HandoffTicketItem>) {
        val signature = tickets.joinToString("|") { "${it.id}:${it.status}:${it.actionsPerformed}:${it.masked}" }
        if (signature == lastRenderedTicketSignature) return
        lastRenderedTicketSignature = signature

        activeHandoffsContainer.removeAllViews()
        receiptsContainer.removeAllViews()

        val waiting = tickets.filter {
            it.status == "PAUSED_FOR_HUMAN" || it.status == "AWAITING_OTP" || it.status == "LIVE_TAKEOVER"
        }
        val completed = tickets.filter {
            it.status == "COMPLETED" || it.status == "APPROVED" || it.status == "HANDED_BACK"
        }.take(3)

        commandDeckCard.visibility = if (waiting.isEmpty()) View.VISIBLE else View.GONE
        compactDeckBar.visibility = if (waiting.isNotEmpty()) View.VISIBLE else View.GONE

        for (ticket in waiting) {
            when (ticket.status) {
                "PAUSED_FOR_HUMAN" -> activeHandoffsContainer.addView(buildApprovalHeroCard(ticket))
                "AWAITING_OTP" -> activeHandoffsContainer.addView(buildBlindOtpCard(ticket))
                "LIVE_TAKEOVER" -> activeHandoffsContainer.addView(buildTakeoverCard(ticket))
            }
        }

        if (completed.isNotEmpty()) {
            val header = sectionHeader("RECENT ZERO-LEAK RECEIPTS").apply {
                setPadding(dp(2), dp(4), 0, dp(6))
            }
            receiptsContainer.addView(header)
            for (ticket in completed) {
                receiptsContainer.addView(buildReceiptCard(ticket))
            }
        }
    }

    private fun humanizeTicketTitle(ticket: HandoffTicketItem): String {
        val raw = ticket.summary.ifBlank { ticket.action }
        if (ticket.kind == "blind_fill" && ticket.origin.isNotBlank()) {
            val host = try {
                Uri.parse(ticket.origin).let { uri ->
                    val h = uri.host ?: ticket.origin
                    if (uri.port > 0) "$h:${uri.port}" else h
                }
            } catch (_: Exception) {
                ticket.origin
            }
            return "Fill Saved Credential · $host"
        }
        return raw
    }

    private fun buildApprovalHeroCard(ticket: HandoffTicketItem): LinearLayout {
        val (outer, inner) = makeAccentCard(accentColor = cAmber, topAccent = true)

        val kickerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, 0, 0, dp(6))
        }
        val kicker = TextView(this).apply {
            text = "PAUSED_FOR_HUMAN"
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(cAmberInk)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val isCritical = ticket.riskLevel.equals("critical", ignoreCase = true)
        val riskPill = makeBadge(
            text = ticket.riskLevel.uppercase(),
            bgColor = if (isCritical) cCrimsonBg else cAmberBg,
            fgColor = if (isCritical) cCrimson else cAmberInk,
            strokeColor = if (isCritical) cCrimsonBorder else cAmberBorder,
        )
        kickerRow.addView(kicker)
        kickerRow.addView(riskPill)

        val titleView = TextView(this).apply {
            text = humanizeTicketTitle(ticket)
            textSize = 17.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(cInk)
            setPadding(0, 0, 0, dp(10))
        }

        val dividerTop = View(this).apply {
            setBackgroundColor(cBorder)
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
        }
        val kvBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(6), 0, dp(6))
        }
        addKvRow(kvBox, "Agent", ticket.agent)
        if (ticket.origin.isNotBlank()) addKvRow(kvBox, "Origin", ticket.origin)
        addKvRow(kvBox, "Action", ticket.action)
        if (!ticket.vaultRef.isNullOrBlank()) {
            addKvRow(kvBox, "Vault", "${ticket.vaultRef} (0 B)", cEmerald)
        }
        val dividerBot = View(this).apply {
            setBackgroundColor(cBorder)
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1)).apply {
                bottomMargin = dp(10)
            }
        }

        val actionRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val approveBtn = primaryButton("Approve & Continue", topMarginDp = 0) {
            approveTicketAsync(ticket)
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.3f).apply {
                marginEnd = dp(8)
            }
        }
        val inspectBtn = outlinedButton("Take Over (5s)") {
            openPocketInboxWebView()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        actionRow.addView(approveBtn)
        actionRow.addView(inspectBtn)

        val footerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(10), 0, 0)
        }
        val transportMeta = TextView(this).apply {
            text = "Keystore P-256 Signed · 0 B to LLM"
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(cEmerald)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val rejectLink = TextView(this).apply {
            text = "Reject"
            textSize = 12.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(cCrimson)
            paintFlags = paintFlags or Paint.UNDERLINE_TEXT_FLAG
            setPadding(dp(10), dp(4), dp(2), dp(4))
            setOnClickListener { rejectTicketAsync(ticket.id) }
        }
        footerRow.addView(transportMeta)
        footerRow.addView(rejectLink)

        inner.addView(kickerRow)
        inner.addView(titleView)
        inner.addView(dividerTop)
        inner.addView(kvBox)
        inner.addView(dividerBot)
        inner.addView(actionRow)
        inner.addView(footerRow)
        return outer
    }

    private fun buildBlindOtpCard(ticket: HandoffTicketItem): LinearLayout {
        val (outer, inner) = makeAccentCard(accentColor = cEmerald, topAccent = false)

        val kickerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, 0, 0, dp(4))
        }
        val kicker = TextView(this).apply {
            text = "● AWAITING BLIND OTP"
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(cEmerald)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val vaultTag = TextView(this).apply {
            text = "tiara-vault"
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(cMuted)
        }
        kickerRow.addView(kicker)
        kickerRow.addView(vaultTag)

        val titleView = TextView(this).apply {
            text = ticket.summary.ifBlank { "Scoped 2FA Verification" }
            textSize = 15.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(cInk)
            setPadding(0, 0, 0, dp(8))
        }
        val kvBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        addKvRow(kvBox, "Origin", ticket.origin)
        addKvRow(kvBox, "Privacy", "0 B to LLM · PII stripped", cEmerald)

        val otpRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) }
        }
        val otpEdit = EditText(this).apply {
            hint = "6-digit SMS code"
            textSize = 14f
            setTextColor(cInk)
            setHintTextColor(Color.parseColor("#9C968B"))
            inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = GradientDrawable().apply {
                setColor(cSubtle)
                cornerRadius = dp(10).toFloat()
                setStroke(dp(1), cBorderStrong)
            }
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
        }
        val injectBtn = primaryButton("Inject (0 B)", topMarginDp = 0) {
            val digits = otpEdit.text?.toString()?.trim().orEmpty()
            if (digits.length < 4) return@primaryButton
            otpEdit.setText("")
            val cfg = store.load()
            networkExecutor.execute {
                val res = BlindOtpClient.deliver(
                    hubUrl = cfg.hubUrl,
                    pairToken = cfg.pairToken,
                    origin = ticket.origin,
                    message = "Verification code $digits",
                    source = "android_companion_manual",
                    runId = ticket.id,
                )
                runOnUiThread {
                    if (isFinishing || isDestroyed) return@runOnUiThread
                    statusFooterNote.text = if (res.ok) {
                        "Blind OTP ${res.masked ?: "••••••"} injected (0 B to LLM)."
                    } else {
                        "Blind OTP delivery failed (${res.errorCode ?: res.statusCode})."
                    }
                    checkHubHealthAsync(cfg, showRecoveryOnFailure = false)
                }
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            )
        }
        otpRow.addView(otpEdit)
        otpRow.addView(injectBtn)

        val keypadBtn = outlinedButton("Open Blind Keypad in Pocket Inbox") {
            openPocketInboxWebView()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(8) }
        }

        inner.addView(kickerRow)
        inner.addView(titleView)
        inner.addView(kvBox)
        inner.addView(otpRow)
        inner.addView(keypadBtn)
        return outer
    }

    private fun buildTakeoverCard(ticket: HandoffTicketItem): LinearLayout {
        val (outer, inner) = makeAccentCard(accentColor = cObsidian, topAccent = true)

        val kickerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, 0, 0, dp(4))
        }
        val kicker = TextView(this).apply {
            text = "LIVE_TAKEOVER"
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(cInk)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val agentView = TextView(this).apply {
            text = ticket.agent
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(cMuted)
        }
        kickerRow.addView(kicker)
        kickerRow.addView(agentView)

        val titleView = TextView(this).apply {
            text = ticket.summary.ifBlank { "Live Chrome Touch Takeover" }
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(cInk)
            setPadding(0, 0, 0, dp(10))
        }

        val takeoverBtn = primaryButton("Open Live Touch Takeover", topMarginDp = 0) {
            openPocketInboxWebView()
        }

        inner.addView(kickerRow)
        inner.addView(titleView)
        inner.addView(takeoverBtn)
        return outer
    }

    private fun buildReceiptCard(ticket: HandoffTicketItem): LinearLayout {
        val (outer, inner) = makeAccentCard(accentColor = cEmerald, topAccent = false)
        val kickerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, 0, 0, dp(3))
        }
        val labelText = when (ticket.kind) {
            "blind_otp" -> "✓ BLIND OTP INJECTED"
            "blind_fill" -> "✓ BLIND VAULT FILLED"
            "takeover" -> "✓ HANDED BACK"
            else -> "✓ ${ticket.status}"
        }
        val kicker = TextView(this).apply {
            text = labelText
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(cEmerald)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        val rightMeta = TextView(this).apply {
            text = when {
                ticket.masked != null -> "${ticket.masked} (0 B)"
                ticket.hardwareSigned -> "✓ P-256 Signed"
                else -> ticket.agent
            }
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(if (ticket.hardwareSigned) cEmerald else cMuted)
        }
        kickerRow.addView(kicker)
        kickerRow.addView(rightMeta)

        val summaryView = TextView(this).apply {
            text = ticket.summary.ifBlank { ticket.origin.ifBlank { ticket.action } }
            textSize = 12.5f
            setTextColor(cInk)
            maxLines = 2
            ellipsize = TextUtils.TruncateAt.END
        }
        inner.addView(kickerRow)
        inner.addView(summaryView)
        return outer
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
                    deviceLabel = "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}".trim(),
                )
                if (ok) {
                    registeredKeyHubUrl = cfg.hubUrl
                }
            } catch (_: Exception) {
                // Non-fatal if Keystore unavailable
            }
        }
    }

    private fun approveTicketAsync(ticket: HandoffTicketItem) {
        val cfg = store.load()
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
                                "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}".trim(),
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
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (ok) {
                    statusFooterNote.text = if (proof != null) {
                        "Approved & hardware-signed (ECDSA P-256 · ${proof.keyId.take(8)})."
                    } else {
                        "Approved ticket cleanly."
                    }
                    checkHubHealthAsync(cfg, showRecoveryOnFailure = false)
                } else {
                    showErrorBanner(
                        RecoveryBannerState(
                            title = "Approval Failed",
                            message = "Could not approve ticket on Hub. Open Pocket Inbox or retry.",
                            primary = RecoveryAction("Open Pocket Inbox") { openPocketInboxWebView() },
                            secondary = RecoveryAction("Refresh") { refreshAllStatus(true) },
                        ),
                    )
                }
            }
        }
    }

    private fun rejectTicketAsync(ticketId: String) {
        val cfg = store.load()
        networkExecutor.execute {
            val ok = BlindOtpClient.rejectTicket(cfg.hubUrl, cfg.pairToken, ticketId)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (ok) {
                    statusFooterNote.text = "Rejected ticket — agent halted."
                    checkHubHealthAsync(cfg, showRecoveryOnFailure = false)
                }
            }
        }
    }

    private fun triggerKillAll() {
        val cfg = store.load()
        if (cfg.pairToken.isBlank()) return
        networkExecutor.execute {
            val ok = BlindOtpClient.killAll(cfg.hubUrl, cfg.pairToken)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                statusFooterNote.text = if (ok) {
                    "Kill Switch engaged — all active agent handoffs halted."
                } else {
                    "Kill Switch request failed — verify Hub connectivity."
                }
                checkHubHealthAsync(cfg, showRecoveryOnFailure = false)
            }
        }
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
                    selectTab(ActiveTab.INBOX)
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
        selectTab(ActiveTab.PAIR_AND_SHIELD)
        manualFieldsWrap.visibility = View.VISIBLE
        manualDetailsTitle.text = "Manual Pairing Details ▾"
        rootScroll.post {
            rootScroll.smoothScrollTo(0, manualDetailsTitle.top)
            hubInput.requestFocus()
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

    private fun refreshAllStatus(showRecoveryOnFailure: Boolean = false) {
        updateLocalStatusBadges()
        val cfg = store.load()
        if (cfg.pairToken.isBlank()) {
            lastHubStatus = null
            applyBadge(hubStatusBadge, "Not Paired", cSubtle, cMuted, cBorder)
            applyHeaderStatus(connected = false, waitingCount = 0, latencyMs = 0L, paired = false)
            inboxSummaryText.text = "Scan the terminal QR code or open Pair & Shield to connect your Hub."
            renderLiveTickets(emptyList())
            return
        }
        applyBadge(hubStatusBadge, "Checking…", cAmberBg, cAmberInk, cAmberBorder)
        checkHubHealthAsync(cfg, showRecoveryOnFailure)
    }

    private fun updateLocalStatusBadges() {
        val notifGranted = BlindNotificationListenerService.isPermissionGranted(this)
        val notifConnected = BlindNotificationListenerService.isConnected
        when {
            notifGranted && notifConnected ->
                applyBadge(notifStatusBadge, "Active", cEmeraldBg, cEmerald, cEmeraldBorder)
            notifGranted ->
                applyBadge(notifStatusBadge, "Granted", cEmeraldBg, cEmerald, cEmeraldBorder)
            else ->
                applyBadge(notifStatusBadge, "Not Granted", cAmberBg, cAmberInk, cAmberBorder)
        }

        val smsGranted = checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED
        if (smsGranted) {
            applyBadge(smsStatusBadge, "Granted", cEmeraldBg, cEmerald, cEmeraldBorder)
        } else {
            applyBadge(smsStatusBadge, "Not Granted", cAmberBg, cAmberInk, cAmberBorder)
        }
    }

    private fun checkHubHealthAsync(cfg: CompanionConfig, showRecoveryOnFailure: Boolean) {
        networkExecutor.execute {
            val result = BlindOtpClient.checkHealth(cfg.hubUrl, cfg.pairToken)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                lastHubStatus = result
                if (result.connected) {
                    ensureDeviceKeyRegisteredAsync(cfg)
                    clearErrorBanner()
                    applyBadge(hubStatusBadge, "Connected · ${result.latencyMs}ms", cEmeraldBg, cEmerald, cEmeraldBorder)
                    applyHeaderStatus(
                        connected = true,
                        waitingCount = result.waitingCount,
                        latencyMs = result.latencyMs,
                        paired = true,
                    )
                    val cdpNote = if (result.cdpConnected) {
                        "Chrome CDP (${result.cdpTabCount} tab${if (result.cdpTabCount == 1) "" else "s"})"
                    } else {
                        "Simulator ready"
                    }
                    inboxSummaryText.text = if (result.waitingCount > 0) {
                        "${result.pendingSummary ?: "${result.waitingCount} waiting"} · $cdpNote"
                    } else {
                        "Connected (${result.latencyMs}ms) · $cdpNote · Listening for agent handoffs."
                    }
                    renderLiveTickets(result.tickets)
                } else {
                    applyHeaderStatus(connected = false, waitingCount = 0, latencyMs = 0L, paired = true)
                    when (result.errorCode) {
                        "UNAUTHORIZED" -> {
                            applyBadge(hubStatusBadge, "Token Invalid", cCrimsonBg, cCrimson, cCrimsonBorder)
                            if (showRecoveryOnFailure) {
                                showErrorBanner(
                                    RecoveryBannerState(
                                        title = "Pairing Token Rejected (401)",
                                        message = "The Hub rejected this token. Re-scan the latest QR code from `opentiara start`.",
                                        primary = RecoveryAction("Scan New QR") { startQrPairingFlow() },
                                        secondary = RecoveryAction("Edit Token") { focusManualPairing() },
                                    ),
                                )
                            }
                        }

                        "RATE_LIMITED" -> {
                            applyBadge(hubStatusBadge, "Rate Limited", cAmberBg, cAmberInk, cAmberBorder)
                            if (showRecoveryOnFailure) {
                                showErrorBanner(
                                    RecoveryBannerState(
                                        title = "Too Many Attempts (429)",
                                        message = "Wait 60 seconds before retrying pairing.",
                                        primary = RecoveryAction("Retry") { refreshAllStatus(true) },
                                    ),
                                )
                            }
                        }

                        "TLS_ERROR" -> {
                            applyBadge(hubStatusBadge, "TLS Error", cCrimsonBg, cCrimson, cCrimsonBorder)
                            if (showRecoveryOnFailure) {
                                showErrorBanner(
                                    RecoveryBannerState(
                                        title = "TLS Certificate Error",
                                        message = "HTTPS handshake failed for ${cfg.hubUrl}. Verify Tailscale Serve or Cloudflare Tunnel.",
                                        primary = RecoveryAction("Edit Hub URL") { focusManualPairing() },
                                        secondary = RecoveryAction("Scan QR") { startQrPairingFlow() },
                                    ),
                                )
                            }
                        }

                        else -> {
                            applyBadge(hubStatusBadge, "Unreachable", cCrimsonBg, cCrimson, cCrimsonBorder)
                            inboxSummaryText.text = "Hub unreachable at ${cfg.hubUrl}. Ensure `opentiara start` or `adb reverse` is active."
                            if (showRecoveryOnFailure) {
                                showErrorBanner(
                                    RecoveryBannerState(
                                        title = "Hub Unreachable",
                                        message = "Could not reach ${cfg.hubUrl} (${result.errorCode ?: "NETWORK_ERROR"}).",
                                        primary = RecoveryAction("Retry Connection") { refreshAllStatus(true) },
                                        secondary = RecoveryAction("Scan New QR") { startQrPairingFlow() },
                                    ),
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    private fun applyHeaderStatus(connected: Boolean, waitingCount: Int, latencyMs: Long, paired: Boolean) {
        val dotColor = when {
            !paired || !connected -> cMuted
            waitingCount > 0 -> cAmber
            else -> cEmerald
        }
        (brandStatusDot.background as? GradientDrawable)?.setColor(dotColor)

        when {
            !paired -> applyBadge(headerRightPill, "Pair", cSurface, cMuted, cBorder)
            !connected -> applyBadge(headerRightPill, "Offline", cCrimsonBg, cCrimson, cCrimsonBorder)
            waitingCount > 0 -> applyBadge(headerRightPill, "● $waitingCount waiting", cAmberBg, cAmberInk, cAmberBorder)
            else -> applyBadge(headerRightPill, "● ${latencyMs}ms", cEmeraldBg, cEmerald, cEmeraldBorder)
        }
    }

    private fun applyBadge(view: TextView, labelText: String, bgColor: Int, fgColor: Int, strokeColor: Int) {
        view.text = labelText
        view.setTextColor(fgColor)
        view.background = GradientDrawable().apply {
            setColor(bgColor)
            cornerRadius = dp(999).toFloat()
            setStroke(dp(1), strokeColor)
        }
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
    }

    private fun clearErrorBanner() {
        errorBannerCard.visibility = View.GONE
    }

    companion object {
        private const val POLL_INTERVAL_MS = 2500L
    }
}
