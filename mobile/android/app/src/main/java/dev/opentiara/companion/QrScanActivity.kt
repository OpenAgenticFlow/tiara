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

        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.parseColor("#141413"))
        }

        WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP,
            )
        }

        fun floatingCircleBtn(label: String, desc: String, onClick: () -> Unit): Button {
            return Button(this).apply {
                text = label
                contentDescription = desc
                isAllCaps = false
                textSize = 14f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.WHITE)
                gravity = Gravity.CENTER
                minWidth = 0
                minimumWidth = 0
                minHeight = 0
                minimumHeight = 0
                setPadding(0, 0, 0, 0)
                background = GradientDrawable().apply {
                    setColor(Color.argb(165, 20, 20, 19))
                    shape = GradientDrawable.OVAL
                    setStroke(dp(1), Color.argb(70, 255, 255, 255))
                }
                layoutParams = LinearLayout.LayoutParams(dp(42), dp(42))
                setOnClickListener { onClick() }
            }
        }

        val backBtn = floatingCircleBtn("✕", "Close QR Scanner") {
            setResult(RESULT_CANCELED)
            finish()
        }

        val titleView = TextView(this).apply {
            text = "Scan Pairing QR"
            textSize = 16.5f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }

        torchBtn = floatingCircleBtn("⚡", "Toggle Flashlight") {
            torchEnabled = !torchEnabled
            if (torchEnabled) {
                barcodeView.setTorchOn()
                (torchBtn.background as? GradientDrawable)?.setColor(Color.parseColor("#D97706"))
            } else {
                barcodeView.setTorchOff()
                (torchBtn.background as? GradientDrawable)?.setColor(Color.argb(165, 20, 20, 19))
            }
        }

        topBar.addView(backBtn)
        topBar.addView(titleView)
        topBar.addView(torchBtn)

        barcodeView = DecoratedBarcodeView(this).apply {
            barcodeView.decoderFactory = DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE))
            setStatusText("")
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        }

        val viewfinderFrame = View(this).apply {
            background = GradientDrawable().apply {
                setColor(Color.TRANSPARENT)
                cornerRadius = dp(28).toFloat()
                setStroke(dp(2), Color.argb(220, 255, 255, 255))
            }
            layoutParams = FrameLayout.LayoutParams(dp(240), dp(240), Gravity.CENTER)
        }

        val hintBanner = TextView(this).apply {
            text = "Point at the QR code from `npx opentiara`"
            textSize = 13.5f
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            setPadding(dp(18), dp(12), dp(18), dp(12))
            background = GradientDrawable().apply {
                setColor(Color.argb(185, 20, 20, 19))
                cornerRadius = dp(999).toFloat()
            }
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL,
            ).apply {
                setMargins(dp(20), dp(16), dp(20), dp(34))
            }
        }

        ViewCompat.setOnApplyWindowInsetsListener(root) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            topBar.setPadding(dp(16), bars.top + dp(14), dp(16), dp(14))
            (hintBanner.layoutParams as FrameLayout.LayoutParams).bottomMargin = bars.bottom + dp(34)
            insets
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

        root.addView(barcodeView)
        root.addView(viewfinderFrame)
        root.addView(hintBanner)
        root.addView(topBar)
        root.addView(permissionOverlay)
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
