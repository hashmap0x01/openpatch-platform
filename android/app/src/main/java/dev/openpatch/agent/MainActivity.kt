package dev.openpatch.agent

import android.Manifest
import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast

/**
 * A small, dependency-free control panel: enroll this device, see the last
 * contact, sync now, open the system update screen or turn protection on.
 * Everything else runs in AgentService.
 */
class MainActivity : Activity() {
    private lateinit var statusTitle: TextView
    private lateinit var statusBody: TextView
    private lateinit var statusDot: View
    private lateinit var serverInput: EditText
    private lateinit var tokenInput: EditText
    private lateinit var hostnameInput: EditText
    private lateinit var form: LinearLayout
    private lateinit var enrollButton: Button
    private lateinit var logView: TextView
    private lateinit var contentRoot: LinearLayout
    private lateinit var scrollRoot: ScrollView
    private lateinit var reEnrollButton: Button
    private lateinit var syncButton: Button
    private val handler = Handler(Looper.getMainLooper())
    private val refresh = object : Runnable {
        override fun run() {
            renderStatus()
            handler.postDelayed(this, 2000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 42)
        }
        setContentView(buildUi())
        applySystemBarInsets()
        serverInput.setText(AgentConfig.serverUrl(this))
        hostnameInput.setText(AgentConfig.hostname(this).ifBlank { DeviceScan.hostname(this) })
        if (AgentConfig.enrolled(this)) startAgent()
    }

    override fun onResume() {
        super.onResume()
        handler.post(refresh)
    }

    override fun onPause() {
        handler.removeCallbacks(refresh)
        super.onPause()
    }

    private fun buildUi(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(28))
            setBackgroundColor(Color.parseColor("#0b1220"))
        }
        contentRoot = root

        root.addView(TextView(this).apply {
            text = "OpenPatch Agent"
            setTextColor(Color.parseColor("#e6edf7"))
            textSize = 25f
            setTypeface(typeface, Typeface.BOLD)
        })
        root.addView(TextView(this).apply {
            text = "Endpoint protection for this Android device"
            setTextColor(Color.parseColor("#93a4bd"))
            textSize = 13f
            setPadding(0, dp(4), 0, dp(18))
        })

        val statusCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(14), dp(16), dp(14))
            setBackgroundResource(R.drawable.card_bg)
        }
        val statusRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        statusDot = View(this).apply {
            setBackgroundColor(Color.parseColor("#6b7c93"))
            layoutParams = LinearLayout.LayoutParams(dp(9), dp(9)).apply { rightMargin = dp(9) }
        }
        statusRow.addView(statusDot)
        statusTitle = TextView(this).apply {
            text = "Not enrolled"
            setTextColor(Color.parseColor("#e6edf7"))
            textSize = 15f
            setTypeface(typeface, Typeface.BOLD)
        }
        statusRow.addView(statusTitle)
        statusCard.addView(statusRow)
        statusBody = TextView(this).apply {
            text = "Enter the server address and an enrollment token to start."
            setTextColor(Color.parseColor("#93a4bd"))
            textSize = 12f
            setPadding(0, dp(8), 0, 0)
            setLineSpacing(0f, 1.15f)
        }
        statusCard.addView(statusBody)
        root.addView(statusCard)

        form = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(18), 0, 0)
        }
        serverInput = field("Server URL", "http://192.168.1.10:3000", InputType.TYPE_TEXT_VARIATION_URI)
        tokenInput = field("Enrollment token", "Paste a one-use token from Deploy", InputType.TYPE_CLASS_TEXT)
        hostnameInput = field("Device name", "", InputType.TYPE_CLASS_TEXT)
        form.addView(label("Server URL"))
        form.addView(serverInput)
        form.addView(label("Enrollment token"))
        form.addView(tokenInput)
        form.addView(label("Device name"))
        form.addView(hostnameInput)
        enrollButton = Button(this).apply {
            text = "Enroll this device"
            setTextColor(Color.parseColor("#062018"))
            backgroundTintList = android.content.res.ColorStateList.valueOf(Color.parseColor("#34d399"))
            setOnClickListener { enroll() }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = dp(14) }
        }
        form.addView(enrollButton)
        root.addView(form)

        val actions = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, dp(18), 0, 0)
        }
        syncButton = action("Sync now") { startAgent(AgentService.ACTION_SYNC) }
        actions.addView(syncButton)
        actions.addView(action("Open system update") {
            runCatching { startActivity(Intent("android.settings.SYSTEM_UPDATE_SETTINGS").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
                .onFailure { startActivity(Intent(Settings.ACTION_DEVICE_INFO_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
        })
        actions.addView(action("Enable device protection") { enableDeviceAdmin() })
        reEnrollButton = action("Re-enroll this device") {
            AgentConfig.clear(this)
            stopService(Intent(this, AgentService::class.java))
            form.visibility = View.VISIBLE
            renderStatus()
        }
        actions.addView(reEnrollButton)
        actions.addView(action("Stop endpoint protection", danger = true) {
            val intent = Intent(this, AgentService::class.java).setAction(AgentService.ACTION_STOP)
            startService(intent)
            AgentConfig.note(this, "Protection stopped by the operator")
            renderStatus()
        })
        root.addView(actions)

        root.addView(TextView(this).apply {
            text = "RECENT ACTIVITY"
            setTextColor(Color.parseColor("#6b7c93"))
            textSize = 10f
            letterSpacing = 0.12f
            setPadding(0, dp(24), 0, dp(6))
        })
        logView = TextView(this).apply {
            setTextColor(Color.parseColor("#a9b8cc"))
            textSize = 10.5f
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        // Recent activity gets its own fixed-height scroll box so a long log
        // scrolls inside the card instead of stretching the whole page.
        val logBox = ScrollView(this).apply {
            setBackgroundResource(R.drawable.card_bg)
            isVerticalScrollBarEnabled = true
            isFillViewport = true
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(170),
            )
            addView(logView)
        }
        root.addView(logBox)

        root.addView(TextView(this).apply {
            text = "Android limits silent system updates. The agent reports the security patch level and " +
                "hardening checks, opens the system update screen, and can install managed APKs with your " +
                "approval. Silent OS updates require device-owner provisioning."
            setTextColor(Color.parseColor("#6b7c93"))
            textSize = 10f
            setLineSpacing(0f, 1.15f)
            setPadding(0, dp(14), 0, 0)
        })

        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0b1220"))
            isFillViewport = true
            addView(root)
        }
        scrollRoot = scroll
        return scroll
    }

    /**
     * Android 15+ draws app content edge-to-edge for targetSdk 35, so the
     * status bar and the navigation/IME area overlap the content unless the
     * root padding accounts for the window insets. Older releases report zero
     * insets here and keep their normal layout.
     */
    private fun applySystemBarInsets() {
        scrollRoot.setOnApplyWindowInsetsListener { _, insets ->
            val top: Int
            val bottom: Int
            if (Build.VERSION.SDK_INT >= 30) {
                val bars = insets.getInsets(
                    WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime(),
                )
                top = bars.top
                bottom = bars.bottom
            } else {
                @Suppress("DEPRECATION")
                top = insets.systemWindowInsetTop
                @Suppress("DEPRECATION")
                bottom = insets.systemWindowInsetBottom
            }
            contentRoot.setPadding(dp(20), dp(24) + top, dp(20), dp(28) + bottom)
            insets
        }
        scrollRoot.requestApplyInsets()
    }

    private fun label(text: String) = TextView(this).apply {
        this.text = text
        setTextColor(Color.parseColor("#93a4bd"))
        textSize = 11f
        setPadding(0, dp(10), 0, dp(4))
    }

    private fun field(hint: String, placeholder: String, type: Int) = EditText(this).apply {
        this.hint = placeholder
        inputType = type
        setTextColor(Color.parseColor("#e6edf7"))
        setHintTextColor(Color.parseColor("#5d6f88"))
        textSize = 13f
        setSingleLine(true)
        setBackgroundResource(R.drawable.input_bg)
        setPadding(dp(12), dp(10), dp(12), dp(10))
    }

    private fun action(text: String, danger: Boolean = false, onClick: () -> Unit) = Button(this).apply {
        this.text = text
        setTextColor(Color.parseColor(if (danger) "#f87171" else "#dbe6f5"))
        backgroundTintList = android.content.res.ColorStateList.valueOf(Color.parseColor("#131c2b"))
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT,
        ).apply { bottomMargin = dp(8) }
    }

    private fun enroll() {
        val server = serverInput.text.toString().trim().trimEnd('/')
        val token = tokenInput.text.toString().trim()
        val hostname = hostnameInput.text.toString().trim().ifBlank { DeviceScan.hostname(this) }
        if (!server.startsWith("http://") && !server.startsWith("https://")) {
            toast("Server URL must start with http:// or https://")
            return
        }
        if (token.isBlank()) {
            toast("Paste an enrollment token from the Deploy screen")
            return
        }
        enrollButton.isEnabled = false
        enrollButton.text = "Enrolling…"
        Thread {
            try {
                val result = AgentApi.register(
                    server, token, hostname,
                    DeviceScan.osVersion(), Build.ID,
                    System.getProperty("os.version").orEmpty(),
                    Build.SUPPORTED_ABIS.firstOrNull().orEmpty(),
                    DeviceScan.securityPatch(),
                )
                val secret = result.getString("agent_secret")
                val nodeId = result.getString("node_id")
                AgentConfig.saveEnrollment(this, server, secret, nodeId, hostname)
                AgentConfig.setStopRequested(this, false)
                AgentConfig.note(this, "Enrolled as $hostname")
                runOnUiThread {
                    form.visibility = View.GONE
                    toast("Enrolled. Starting endpoint protection.")
                    startAgent()
                    renderStatus()
                }
            } catch (error: Exception) {
                runOnUiThread {
                    toast(error.message ?: "Enrollment failed")
                    AgentConfig.note(this, "Enrollment failed: ${error.message}")
                }
            } finally {
                runOnUiThread {
                    enrollButton.isEnabled = true
                    enrollButton.text = "Enroll this device"
                }
            }
        }.start()
    }

    private fun startAgent(action: String? = null) {
        if (!AgentConfig.enrolled(this)) return
        val intent = Intent(this, AgentService::class.java)
        if (action != null) intent.action = action
        if (Build.VERSION.SDK_INT >= 26) startForegroundService(intent) else startService(intent)
    }

    private fun renderStatus() {
        val enrolled = AgentConfig.enrolled(this)
        val heartbeat = AgentConfig.lastHeartbeat(this)
        val inventory = AgentConfig.lastInventory(this)
        val error = AgentConfig.lastError(this)
        if (enrolled) {
            statusDot.setBackgroundColor(
                Color.parseColor(
                    when {
                        AgentConfig.stopRequested(this) -> "#f59e0b"
                        error.isNotBlank() -> "#f87171"
                        heartbeat > 0 -> "#34d399"
                        else -> "#6b7c93"
                    },
                ),
            )
            statusTitle.text = when {
                AgentConfig.stopRequested(this) -> "Protection stopped"
                heartbeat > 0 -> "Connected"
                else -> "Enrolled · waiting for first contact"
            }
            statusBody.text = buildString {
                append(AgentConfig.hostname(this@MainActivity))
                append("\n")
                append(AgentConfig.serverUrl(this@MainActivity))
                append("\nLast heartbeat: ")
                append(relative(heartbeat))
                append(" · Last inventory: ")
                append(relative(inventory))
                append("\nSecurity patch: ")
                append(DeviceScan.securityPatch().ifBlank { "not reported" })
                if (error.isNotBlank()) append("\nLast error: $error")
            }
            form.visibility = View.GONE
            reEnrollButton.visibility = View.VISIBLE
            syncButton.isEnabled = true
        } else {
            statusDot.setBackgroundColor(Color.parseColor("#6b7c93"))
            statusTitle.text = "Not enrolled"
            statusBody.text = "Enter the server address and an enrollment token to start."
            form.visibility = View.VISIBLE
            reEnrollButton.visibility = View.GONE
            syncButton.isEnabled = false
        }
        logView.text = AgentConfig.log(this).ifBlank { "No activity yet. Enroll to begin." }
    }

    private fun enableDeviceAdmin() {
        val component = DeviceProtectionReceiver.component(this)
        val dpm = getSystemService(DevicePolicyManager::class.java)
        if (dpm?.isAdminActive(component) == true) {
            toast("Device protection is already enabled")
            return
        }
        val intent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN)
            .putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, component)
            .putExtra(
                DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                "Lets OpenPatch enforce a secure lock screen and wipe this device if it is lost.",
            )
        runCatching { startActivity(intent) }.onFailure { toast("This device does not offer device administration") }
    }

    private fun relative(at: Long): String {
        if (at <= 0) return "never"
        val seconds = (System.currentTimeMillis() - at) / 1000
        return when {
            seconds < 10 -> "just now"
            seconds < 60 -> "${seconds}s ago"
            seconds < 3600 -> "${seconds / 60}m ago"
            seconds < 86_400 -> "${seconds / 3600}h ago"
            else -> "${seconds / 86_400}d ago"
        }
    }

    private fun toast(message: String) = Toast.makeText(this, message, Toast.LENGTH_LONG).show()

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()
}
