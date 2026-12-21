package dev.opentiara.companion

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.net.http.SslError
import android.os.Bundle
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.webkit.CookieManager
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import java.net.URI
import java.util.concurrent.Executors

/**
 * Origin-pinned embedded WebView for OpenTiara Pocket Inbox & Live Chrome Takeover.
 * Security invariants:
 * - Pinned strictly to the validated Hub origin (blocks external redirects/navigation).
 * - Disables file:// and content:// WebView access.
 * - Strictly calls handler.cancel() on SSL/TLS errors and surfaces a clear recovery overlay.
 */
class PocketInboxActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var noticeBanner: TextView
    private lateinit var errorOverlay: LinearLayout
    private lateinit var errorTitleView: TextView
    private lateinit var errorMessageView: TextView

    private var safeHubUrl: String = ""
    private var pairToken: String = ""
    private var pinnedScheme: String = ""
    private var pinnedHost: String = ""
    private var pinnedPort: Int = -1
    private var hasFatalLoadError = false
    private val authExecutor = Executors.newSingleThreadExecutor()

    @SuppressLint("SetJavaScriptEnabled", "SetTextI18n")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val stored = OtpConfigStore(this).load()
        val rawHub = intent.getStringExtra(EXTRA_HUB_URL)?.takeIf { it.isNotBlank() } ?: stored.hubUrl
        pairToken = intent.getStringExtra(EXTRA_PAIR_TOKEN)?.takeIf { it.isNotBlank() } ?: stored.pairToken

        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#F4F2EC"))
        }

        // Top action bar (warm editorial linen header)
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(36), dp(12), dp(10))
            setBackgroundColor(Color.parseColor("#FFFFFF"))
        }

        fun actionBtn(label: String, bgHex: String, fgHex: String = "#FFFFFF", onClick: () -> Unit): Button {
            return Button(this).apply {
                text = label
                isAllCaps = false
                textSize = 12.5f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor(fgHex))
                minWidth = 0
                minimumWidth = 0
                minHeight = dp(36)
                minimumHeight = dp(36)
                setPadding(dp(10), dp(6), dp(10), dp(6))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor(bgHex))
                    cornerRadius = dp(8).toFloat()
                }
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { marginEnd = dp(6) }
                setOnClickListener { onClick() }
            }
        }

        val backBtn = actionBtn("← Back", "#F4F2EC", "#151513") {
            finish()
        }.apply {
            contentDescription = "Back to Companion"
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#FAF8F4"))
                cornerRadius = dp(8).toFloat()
                setStroke(dp(1), Color.parseColor("#D1CBC0"))
            }
        }

        val titleCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(6)
                marginEnd = dp(6)
            }
        }

        val headerTitle = TextView(this).apply {
            text = "Pocket Inbox"
            textSize = 15f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#151513"))
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }

        val originSubtitle = TextView(this).apply {
            textSize = 11f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#6B665D"))
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        titleCol.addView(headerTitle)
        titleCol.addView(originSubtitle)

        val reloadBtn = actionBtn("Reload", "#FAF8F4", "#151513") {
            reloadInbox()
        }.apply {
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#FAF8F4"))
                cornerRadius = dp(8).toFloat()
                setStroke(dp(1), Color.parseColor("#D1CBC0"))
            }
        }

        val chromeBtn = actionBtn("Chrome", "#141413", "#FFFFFF") {
            openInChrome()
        }.apply {
            (layoutParams as LinearLayout.LayoutParams).marginEnd = 0
        }

        topBar.addView(backBtn)
        topBar.addView(titleCol)
        topBar.addView(reloadBtn)
        topBar.addView(chromeBtn)

        val divider = View(this).apply {
            setBackgroundColor(Color.parseColor("#E2DDD3"))
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
        }

        noticeBanner = TextView(this).apply {
            textSize = 12.5f
            setTextColor(Color.parseColor("#B45309"))
            setBackgroundColor(Color.parseColor("#FEF8EC"))
            setPadding(dp(14), dp(8), dp(14), dp(8))
            visibility = View.GONE
        }

        val bodyFrame = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f,
            )
        }

        webView = WebView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.setSupportMultipleWindows(false)
            CookieManager.getInstance().setAcceptCookie(true)
            CookieManager.getInstance().setAcceptThirdPartyCookies(this, false)
        }

        errorOverlay = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(24), dp(24), dp(24), dp(24))
            setBackgroundColor(Color.parseColor("#F4F2EC"))
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }

        errorTitleView = TextView(this).apply {
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#B91C1C"))
            gravity = Gravity.CENTER
        }

        errorMessageView = TextView(this).apply {
            textSize = 14f
            setTextColor(Color.parseColor("#6B665D"))
            gravity = Gravity.CENTER
            setPadding(0, dp(10), 0, dp(18))
        }

        val retryBtn = Button(this).apply {
            text = "Retry Pocket Inbox"
            isAllCaps = false
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#141413"))
                cornerRadius = dp(10).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            )
            setOnClickListener { reloadInbox() }
        }

        val overlayBackBtn = Button(this).apply {
            text = "Back to Companion"
            isAllCaps = false
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#151513"))
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                cornerRadius = dp(10).toFloat()
                setStroke(dp(1), Color.parseColor("#D1CBC0"))
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) }
            setOnClickListener { finish() }
        }

        errorOverlay.addView(errorTitleView)
        errorOverlay.addView(errorMessageView)
        errorOverlay.addView(retryBtn)
        errorOverlay.addView(overlayBackBtn)

        bodyFrame.addView(webView)
        bodyFrame.addView(errorOverlay)

        root.addView(topBar)
        root.addView(divider)
        root.addView(noticeBanner)
        root.addView(bodyFrame)
        setContentView(root)

        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = true
            isAppearanceLightNavigationBars = true
        }
        val barPadH = dp(12)
        val barPadTop = dp(10)
        val barPadBottom = dp(10)
        ViewCompat.setOnApplyWindowInsetsListener(root) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            topBar.setPadding(barPadH, bars.top + barPadTop, barPadH, barPadBottom)
            bodyFrame.setPadding(0, 0, 0, bars.bottom)
            insets
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (errorOverlay.visibility != View.VISIBLE && webView.canGoBack()) {
                    webView.goBack()
                } else {
                    finish()
                }
            }
        })

        // Validate and pin origin strictly
        try {
            safeHubUrl = OtpExtractor.validateHubUrl(rawHub)
            val uri = URI(safeHubUrl)
            pinnedScheme = uri.scheme.lowercase()
            pinnedHost = uri.host.lowercase()
            pinnedPort = effectivePort(pinnedScheme, uri.port)
            originSubtitle.text = "$pinnedScheme://$pinnedHost${if (uri.port > 0) ":${uri.port}" else ""}"
        } catch (e: Exception) {
            originSubtitle.text = "Invalid Hub URL"
            showErrorOverlay(
                "Invalid or Insecure Hub URL",
                e.message ?: "Use HTTPS (tailscale serve / Cloudflare Tunnel) or http://127.0.0.1.",
            )
            return
        }

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                if (isSamePinnedOrigin(request.url)) {
                    noticeBanner.visibility = View.GONE
                    return false
                }
                noticeBanner.text = "Blocked external navigation outside pinned Hub origin ($pinnedHost)."
                noticeBanner.visibility = View.VISIBLE
                return true
            }

            override fun onReceivedSslError(
                view: WebView,
                handler: SslErrorHandler,
                error: SslError,
            ) {
                handler.cancel()
                hasFatalLoadError = true
                showErrorOverlay(
                    "TLS Certificate Error",
                    "Blocked untrusted HTTPS connection to $pinnedHost (TLS code ${error.primaryError}). Verify your certificate or Tailscale Serve TLS setup.",
                )
            }

            override fun onReceivedError(
                view: WebView,
                request: WebResourceRequest,
                error: WebResourceError,
            ) {
                if (request.isForMainFrame) {
                    hasFatalLoadError = true
                    showErrorOverlay(
                        "Pocket Inbox Unreachable",
                        "Could not connect to $safeHubUrl (${error.description}). Ensure the Hub is running and reachable.",
                    )
                }
            }

            override fun onPageFinished(view: WebView, url: String) {
                if (!hasFatalLoadError) {
                    errorOverlay.visibility = View.GONE
                }
            }
        }

        loadInitialUrl()
    }

    override fun onDestroy() {
        authExecutor.shutdownNow()
        webView.stopLoading()
        webView.destroy()
        super.onDestroy()
    }

    private fun loadInitialUrl() {
        hasFatalLoadError = false
        errorOverlay.visibility = View.GONE
        noticeBanner.visibility = View.GONE
        if (pairToken.isBlank()) {
            webView.loadUrl("$safeHubUrl/?embed=1")
            return
        }
        // Exchange pairToken via POST /auth/pair off main thread so the pairing token
        // never appears in WebView URLs or navigation history.
        authExecutor.execute {
            val result = BlindOtpClient.exchangeSessionCookie(safeHubUrl, pairToken)
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (result.ok && !result.setCookie.isNullOrBlank()) {
                    val cm = CookieManager.getInstance()
                    cm.setCookie(safeHubUrl, result.setCookie)
                    cm.flush()
                    webView.loadUrl("$safeHubUrl/?embed=1")
                } else {
                    hasFatalLoadError = true
                    val title = if (result.errorCode == "UNAUTHORIZED") {
                        "Pairing Token Rejected"
                    } else {
                        "Pocket Inbox Unreachable"
                    }
                    showErrorOverlay(
                        title,
                        "Could not establish authenticated session with $safeHubUrl (${result.errorCode ?: "ERR"}). Verify pairing token and Hub connectivity.",
                    )
                }
            }
        }
    }

    private fun reloadInbox() {
        if (safeHubUrl.isBlank()) return
        if (hasFatalLoadError) {
            loadInitialUrl()
        } else {
            noticeBanner.visibility = View.GONE
            webView.reload()
        }
    }

    private fun openInChrome() {
        if (safeHubUrl.isBlank()) return
        val targetUrl = if (pairToken.isNotBlank()) {
            "$safeHubUrl/?pair=${Uri.encode(pairToken)}"
        } else {
            "$safeHubUrl/"
        }
        val uri = Uri.parse(targetUrl)
        val chromeIntent = Intent(Intent.ACTION_VIEW, uri).apply {
            setPackage("com.android.chrome")
        }
        try {
            startActivity(chromeIntent)
        } catch (_: ActivityNotFoundException) {
            startActivity(Intent(Intent.ACTION_VIEW, uri))
        }
    }

    private fun showErrorOverlay(title: String, message: String) {
        errorTitleView.text = title
        errorMessageView.text = message
        errorOverlay.visibility = View.VISIBLE
    }

    private fun isSamePinnedOrigin(uri: Uri?): Boolean {
        if (uri == null) return false
        val scheme = uri.scheme?.lowercase() ?: return false
        val host = uri.host?.lowercase() ?: return false
        val port = effectivePort(scheme, uri.port)
        return scheme == pinnedScheme && host == pinnedHost && port == pinnedPort
    }

    private fun effectivePort(scheme: String, port: Int): Int {
        if (port > 0) return port
        return when (scheme) {
            "https" -> 443
            "http" -> 80
            else -> -1
        }
    }

    companion object {
        const val EXTRA_HUB_URL = "extra_hub_url"
        const val EXTRA_PAIR_TOKEN = "extra_pair_token"
    }
}
