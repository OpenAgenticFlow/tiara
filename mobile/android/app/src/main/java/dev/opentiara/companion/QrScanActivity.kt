package dev.opentiara.companion

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import com.google.zxing.BarcodeFormat
import com.journeyapps.barcodescanner.BarcodeCallback
import com.journeyapps.barcodescanner.BarcodeResult
import com.journeyapps.barcodescanner.DecoratedBarcodeView
import com.journeyapps.barcodescanner.DefaultDecoderFactory

/**
 * In-app QR camera scanner for OpenTiara pairing codes.
 * Never logs decoded QR payloads (which contain sensitive pairing tokens).
 */
class QrScanActivity : AppCompatActivity() {

    private lateinit var barcodeView: DecoratedBarcodeView
    private lateinit var permissionOverlay: LinearLayout
    private lateinit var torchBtn: Button
    private var torchEnabled = false
    private var scanActive = false

    @SuppressLint("SetTextI18n")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val density = resources.displayMetrics.density
        fun dp(v: Int): Int = (v * density).toInt()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0F172A"))
        }

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(Color.parseColor("#0F172A"))
        }
        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }
        ViewCompat.setOnApplyWindowInsetsListener(root) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            topBar.setPadding(dp(12), bars.top + dp(12), dp(12), dp(12))
            root.setPadding(0, 0, 0, bars.bottom)
            insets
        }

        fun topBarButton(label: String, bgHex: String, onClick: () -> Unit): Button {
            return Button(this).apply {
                text = label
                isAllCaps = false
                textSize = 13f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.WHITE)
                setPadding(dp(12), dp(6), dp(12), dp(6))
                background = GradientDrawable().apply {
                    setColor(Color.parseColor(bgHex))
                    cornerRadius = dp(8).toFloat()
                }
                setOnClickListener { onClick() }
            }
        }

        val backBtn = topBarButton("Back", "#1E293B") {
            setResult(RESULT_CANCELED)
            finish()
        }

        val titleView = TextView(this).apply {
            text = "Scan Pairing QR"
            textSize = 17f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }

        torchBtn = topBarButton("Flash", "#334155") {
            torchEnabled = !torchEnabled
            if (torchEnabled) {
                barcodeView.setTorchOn()
                torchBtn.text = "Flash On"
            } else {
                barcodeView.setTorchOff()
                torchBtn.text = "Flash"
            }
        }

        topBar.addView(backBtn)
        topBar.addView(titleView)
        topBar.addView(torchBtn)

        val contentContainer = FrameLayout(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f,
            )
        }

        barcodeView = DecoratedBarcodeView(this).apply {
            barcodeView.decoderFactory = DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE))
            setStatusText("")
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }

        val hintBanner = TextView(this).apply {
            text = "Point your camera at the QR code printed by `opentiara start`."
            textSize = 13f
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            setPadding(dp(16), dp(12), dp(16), dp(12))
            background = GradientDrawable().apply {
                setColor(Color.argb(185, 15, 23, 42))
                cornerRadius = dp(12).toFloat()
            }
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM,
            ).apply {
                setMargins(dp(16), dp(16), dp(16), dp(24))
            }
        }

        permissionOverlay = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(24), dp(24), dp(24), dp(24))
            setBackgroundColor(Color.parseColor("#0F172A"))
            visibility = View.GONE
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }

        val permTitle = TextView(this).apply {
            text = "Camera Permission Needed"
            textSize = 18f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
        }

        val permBody = TextView(this).apply {
            text = "Allow Camera access to scan the Hub pairing QR code, or return to enter your Hub URL and token manually."
            textSize = 14f
            setTextColor(Color.parseColor("#CBD5E1"))
            gravity = Gravity.CENTER
            setPadding(0, dp(10), 0, dp(18))
        }

        val grantBtn = Button(this).apply {
            text = "Grant Camera Permission"
            isAllCaps = false
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#4F46E5"))
                cornerRadius = dp(10).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            )
            setOnClickListener {
                requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
            }
        }

        val settingsBtn = Button(this).apply {
            text = "Open App Settings"
            isAllCaps = false
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#334155"))
                cornerRadius = dp(10).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) }
            setOnClickListener {
                val appInfo = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                    data = Uri.fromParts("package", packageName, null)
                }
                startActivity(appInfo)
            }
        }

        val manualBtn = Button(this).apply {
            text = "Enter Pairing Details Manually"
            isAllCaps = false
            textSize = 14f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#0F172A"))
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                cornerRadius = dp(10).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(10) }
            setOnClickListener {
                setResult(RESULT_CANCELED)
                finish()
            }
        }

        permissionOverlay.addView(permTitle)
        permissionOverlay.addView(permBody)
        permissionOverlay.addView(grantBtn)
        permissionOverlay.addView(settingsBtn)
        permissionOverlay.addView(manualBtn)

        contentContainer.addView(barcodeView)
        contentContainer.addView(hintBanner)
        contentContainer.addView(permissionOverlay)

        root.addView(topBar)
        root.addView(contentContainer)
        setContentView(root)

        if (!hasCameraPermission()) {
            showPermissionOverlay()
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
        } else {
            startScanning()
        }
    }

    override fun onResume() {
        super.onResume()
        if (hasCameraPermission()) {
            permissionOverlay.visibility = View.GONE
            if (!scanActive) {
                startScanning()
            }
            barcodeView.resume()
        } else {
            showPermissionOverlay()
        }
    }

    override fun onPause() {
        barcodeView.pause()
        super.onPause()
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_CAMERA) {
            if (grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED) {
                permissionOverlay.visibility = View.GONE
                startScanning()
                barcodeView.resume()
            } else {
                showPermissionOverlay()
            }
        }
    }

    private fun hasCameraPermission(): Boolean {
        return checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
    }

    private fun showPermissionOverlay() {
        permissionOverlay.visibility = View.VISIBLE
        torchBtn.isEnabled = false
    }

    private fun startScanning() {
        scanActive = true
        torchBtn.isEnabled = true
        barcodeView.decodeSingle(object : BarcodeCallback {
            override fun barcodeResult(result: BarcodeResult?) {
                val raw = result?.text ?: return
                val data = Intent().putExtra(EXTRA_QR_RAW, raw)
                setResult(RESULT_OK, data)
                finish()
            }
        })
    }

    companion object {
        const val EXTRA_QR_RAW = "extra_qr_raw"
        private const val REQ_CAMERA = 4101
    }
}
