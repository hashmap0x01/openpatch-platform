package dev.openpatch.agent

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.NetworkInterface
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit

/**
 * Builds the same inventory shape as the desktop agents: host facts, installed
 * software and CIS-style hardening checks. Android does not expose a public
 * pending-OS-update API, so the agent never invents patch rows; it reports the
 * installed security patch level and the verifier checks that matter.
 */
object DeviceScan {
    private val iso = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }

    fun hostname(context: Context): String {
        val configured = AgentConfig.hostname(context)
        if (configured.isNotBlank()) return configured
        val androidId = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID).orEmpty()
        val suffix = androidId.takeLast(6).ifBlank { "device" }
        return ("${Build.MANUFACTURER}-${Build.MODEL}")
            .replace(Regex("[^A-Za-z0-9._-]"), "-")
            .take(48) + "-" + suffix
    }

    fun osVersion(): String = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"

    fun securityPatch(): String = Build.VERSION.SECURITY_PATCH.orEmpty()

    fun collect(context: Context): JSONObject {
        val host = JSONObject()
            .put("hostname", hostname(context))
            .put("os_type", "android")
            .put("os_version", osVersion())
            .put("os_build", Build.ID)
            .put("os_ecosystem", "android")
            .put("kernel_version", System.getProperty("os.version").orEmpty())
            .put("arch", Build.SUPPORTED_ABIS.firstOrNull().orEmpty())
            .put("ip_address", localIpv4())
            .put("agent_version", BuildConfig.AGENT_VERSION)
            .put("agent_privilege", privilege(context))
            .put("network_mode", "online")
            .put("pending_reboot", false)

        val inventory = JSONObject()
            .put("node_id", AgentConfig.nodeId(context))
            .put("host", host)
            .put("apps", apps(context))
            .put("checks", checks(context))
            .put("updates", JSONArray())
        return inventory
    }

    private fun privilege(context: Context): String {
        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        return if (dpm != null && dpm.isDeviceOwnerApp(context.packageName)) "device_owner" else "user"
    }

    fun apps(context: Context): JSONArray {
        val manager = context.packageManager
        val result = JSONArray()
        val packages = if (Build.VERSION.SDK_INT >= 33) {
            manager.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            manager.getInstalledPackages(0)
        }
        packages.asSequence()
            .sortedBy { it.packageName }
            .take(800)
            .forEach { info ->
                val label = runCatching {
                    info.applicationInfo?.let { manager.getApplicationLabel(it).toString() }
                }.getOrNull() ?: info.packageName
                val app = JSONObject()
                    .put("name", label.take(180))
                    .put("version", (info.versionName ?: "").take(80))
                    .put("publisher", info.packageName.take(180))
                    .put("source_manager", "android")
                    .put("ecosystem", "android")
                    .put("install_date", iso.format(Date(info.firstInstallTime)))
                result.put(app)
            }
        return result
    }

    fun checks(context: Context): JSONArray {
        val checks = JSONArray()
        fun add(id: String, category: String, title: String, pass: Boolean, evidence: String, hint: String) {
            checks.put(
                JSONObject()
                    .put("check_id", id)
                    .put("category", category)
                    .put("title", title)
                    .put("status", if (pass) "pass" else "fail")
                    .put("evidence", evidence.take(400))
                    .put("remediation_hint", hint)
                    .put("checked_at", AgentApi.now()),
            )
        }

        val keyguard = context.getSystemService(KeyguardManager::class.java)
        val secure = keyguard?.isDeviceSecure ?: false
        add(
            "android-screen-lock", "access", "A screen lock protects the device", secure,
            if (secure) "A secure keyguard is configured" else "No PIN, pattern or password is set",
            "Set a PIN or password under Settings → Security.",
        )

        val dpm = context.getSystemService(DevicePolicyManager::class.java)
        val encryption = dpm?.storageEncryptionStatus ?: DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED
        val encrypted = encryption == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
            encryption == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY ||
            encryption == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER
        add(
            "android-encryption", "data", "Device storage is encrypted", encrypted,
            "Storage encryption status: $encryption",
            "Modern Android devices are encrypted by default; check the device policy.",
        )

        val patch = securityPatch()
        val patchDays = patchAgeDays(patch)
        add(
            "android-security-patch", "patch", "Security patch level is less than 120 days old",
            patchDays in 0..120,
            if (patch.isBlank()) "The build does not report a security patch level" else "$patch ($patchDays days old)",
            "Install the latest system update from Settings → System → System update.",
        )

        val developer = setting(context, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)
        add(
            "android-developer-options", "hardening", "Developer options are disabled", developer != "1",
            "development_settings_enabled=$developer",
            "Turn off Developer options when the device is in production.",
        )

        val adb = setting(context, Settings.Global.ADB_ENABLED)
        add(
            "android-adb", "hardening", "USB debugging is disabled", adb != "1",
            "adb_enabled=$adb",
            "Turn off USB debugging in Developer options.",
        )

        val unknown = context.packageManager.canRequestPackageInstalls()
        add(
            "android-unknown-sources", "hardening", "This app cannot install unknown apps", !unknown,
            "canRequestPackageInstalls=$unknown",
            "Allow installs only while a managed patch is being applied, then turn it off.",
        )

        val root = rootIndicators()
        add(
            "android-root", "hardening", "No root indicators were found", root.isEmpty(),
            if (root.isEmpty()) "No su binaries or test-keys build tags" else root.joinToString(", "),
            "Re-image the device from a trusted build if it is rooted.",
        )

        val timeout = systemSetting(context, Settings.System.SCREEN_OFF_TIMEOUT)?.toLongOrNull() ?: -1
        add(
            "android-screen-timeout", "access", "The screen locks within five minutes", timeout in 1..300_000,
            "screen_off_timeout=${timeout}ms",
            "Set a shorter screen timeout under Settings → Display.",
        )

        val admin = dpm?.isAdminActive(DeviceProtectionReceiver.component(context)) ?: false
        add(
            "android-device-admin", "hardening", "OpenPatch endpoint protection is enabled", admin,
            if (admin) "Device administrator is active" else "Device administrator is not active",
            "Tap Enable protection in the agent app.",
        )

        val verifier = setting(context, "package_verifier_enable")
        add(
            "android-app-verification", "hardening", "Package verification is enabled", verifier != "0",
            "package_verifier_enable=$verifier",
            "Keep Google Play Protect or your verifier enabled.",
        )

        val emulator = Build.FINGERPRINT.contains("generic") || Build.MODEL.contains("Emulator")
        add(
            "android-physical-device", "hardening", "This is not an emulator", !emulator,
            "fingerprint=${Build.FINGERPRINT.take(80)}",
            "Use a physical managed device for production endpoints.",
        )

        return checks
    }

    private fun setting(context: Context, key: String): String? = runCatching {
        Settings.Global.getString(context.contentResolver, key)
    }.getOrNull()

    private fun systemSetting(context: Context, key: String): String? = runCatching {
        Settings.System.getString(context.contentResolver, key)
    }.getOrNull()

    private fun patchAgeDays(patch: String): Int {
        if (patch.isBlank()) return -1
        return runCatching {
            val parsed = SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(patch) ?: return@runCatching -1
            TimeUnit.MILLISECONDS.toDays(System.currentTimeMillis() - parsed.time).toInt()
        }.getOrDefault(-1)
    }

    private fun rootIndicators(): List<String> {
        val found = mutableListOf<String>()
        for (path in listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su")) {
            if (java.io.File(path).exists()) found.add(path)
        }
        if (Build.TAGS?.contains("test-keys") == true) found.add("test-keys build")
        return found
    }

    private fun localIpv4(): String {
        return runCatching {
            NetworkInterface.getNetworkInterfaces().toList()
                .filter { it.isUp && !it.isLoopback }
                .flatMap { it.inetAddresses.toList() }
                .filterIsInstance<Inet4Address>()
                .firstOrNull { it.isSiteLocalAddress }
                ?.hostAddress.orEmpty()
        }.getOrDefault("")
    }

    fun isSystemApp(info: ApplicationInfo): Boolean =
        (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
}
