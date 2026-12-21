package dev.opentiara.companion

import android.Manifest
import android.app.Activity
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
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var store: OtpConfigStore
    private lateinit var hubInput: EditText
    private lateinit var tokenInput: EditText
    private lateinit var originInput: EditText
    private lateinit var relaySwitch: Switch
    private lateinit var statusView: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = OtpConfigStore(this)

        // Allow automated debug E2E runs to pair an ephemeral session cleanly via ADB extras
        if (BuildConfig.DEBUG && intent != null) {
            val extraHub = intent.getStringExtra("hub_url")
            val extraToken = intent.getStringExtra("pair_token")
            val extraOrigin = intent.getStringExtra("allowed_origin")
            if (!extraHub.isNullOrBlank() && !extraToken.isNullOrBlank()) {
                val relayFlag = intent.getBooleanExtra("relay_enabled", true)
                try {
                    store.save(
                        CompanionConfig(
                            hubUrl = extraHub,
                            pairToken = extraToken,
                            allowedOrigin = extraOrigin ?: "http://127.0.0.1:7743",
                            relayEnabled = relayFlag,
                        ),
                    )
                } catch (_: Exception) {
                    // Ignore invalid debug extras
                }
            }
        }

        val current = store.load()
        setContentView(buildUi(current))
        refreshStatus()
    }

    private fun buildUi(config: CompanionConfig): ScrollView {
        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        val root = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#F6F8FB"))
        }

        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(40), dp(20), dp(28))
        }

        val title = TextView(this).apply {
            text = "OpenTiara Android Companion"
            textSize = 22f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#0F172A"))
        }

        val subtitle = TextView(this).apply {
            text = "Zero-Knowledge Blind SMS OTP Bridge · Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"
            textSize = 13f
            setTextColor(Color.parseColor("#64748B"))
            setPadding(0, dp(4), 0, dp(16))
        }

        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(18))
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                cornerRadius = dp(16).toFloat()
                setStroke(dp(1), Color.parseColor("#E2E8F0"))
            }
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

        hubInput = field(config.hubUrl, "https://<tunnel>.trycloudflare.com or http://127.0.0.1:7742")
        tokenInput = field(config.pairToken, "Pairing Bearer Token", password = true)
        originInput = field(config.allowedOrigin, "https://booking.example.com")

        relaySwitch = Switch(this).apply {
            text = "Enable Scoped Blind SMS Relay (Zero LLM Exposure)"
            isChecked = config.relayEnabled
            textSize = 13.5f
            setTextColor(Color.parseColor("#0F172A"))
            setPadding(0, dp(14), 0, dp(10))
        }

        fun styledButton(text: String, bgHex: String, fgHex: String = "#FFFFFF", onClick: () -> Unit): Button {
            return Button(this).apply {
                this.text = text
                isAllCaps = false
                textSize = 14f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor(fgHex))
                gravity = Gravity.CENTER
                background = GradientDrawable().apply {
                    setColor(Color.parseColor(bgHex))
                    cornerRadius = dp(10).toFloat()
                }
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { topMargin = dp(10) }
                setOnClickListener { onClick() }
            }
        }

        val saveBtn = styledButton("Save Pairing & Settings", "#4F46E5") {
            try {
                store.save(
                    CompanionConfig(
                        hubUrl = hubInput.text.toString(),
                        pairToken = tokenInput.text.toString(),
                        allowedOrigin = originInput.text.toString(),
                        relayEnabled = relaySwitch.isChecked,
                    ),
                )
                refreshStatus("Saved pairing securely (zero plaintext logged).")
            } catch (e: Exception) {
                refreshStatus("Blocked: ${e.message}")
            }
        }

        val openInboxBtn = styledButton("Open Pocket Inbox in Chrome", "#059669") {
            val cfg = store.load()
            if (cfg.pairToken.isBlank()) {
                refreshStatus("Save a valid pairing token first.")
            } else {
                val url = "${cfg.hubUrl}/?pair=${Uri.encode(cfg.pairToken)}"
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
            }
        }

        val permBtn = styledButton("Android 15/16 Restricted Settings (App Info)", "#0F172A") {
            val appInfo = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.fromParts("package", packageName, null)
            }
            startActivity(appInfo)
        }

        statusView = TextView(this).apply {
            textSize = 12.5f
            setTextColor(Color.parseColor("#334155"))
            setPadding(dp(12), dp(12), dp(12), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(14) }
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#EEF2FF"))
                cornerRadius = dp(10).toFloat()
            }
        }

        card.addView(label("OpenTiara Hub URL (HTTPS / Tailscale / Loopback)"))
        card.addView(hubInput)
        card.addView(label("Pairing Token"))
        card.addView(tokenInput)
        card.addView(label("Scoped Allowed Origin"))
        card.addView(originInput)
        card.addView(relaySwitch)
        card.addView(saveBtn)
        card.addView(openInboxBtn)
        card.addView(permBtn)
        card.addView(statusView)

        column.addView(title)
        column.addView(subtitle)
        column.addView(card)
        root.addView(column)
        return root
    }

    private fun refreshStatus(note: String? = null) {
        val cfg = store.load()
        val hasSmsPerm = checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED
        val lines = mutableListOf<String>()
        if (!note.isNullOrBlank()) lines.add(note)
        lines.add("Hub: ${cfg.hubUrl}")
        lines.add("Relay: ${if (cfg.relayEnabled) "ENABLED (Scoped)" else "PAUSED"}")
        lines.add("SMS Permission: ${if (hasSmsPerm) "GRANTED" else "Tap Restricted Settings -> Allow -> SMS"}")
        statusView.text = lines.joinToString("\n")
    }
}
