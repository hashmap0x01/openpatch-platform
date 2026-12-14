package dev.openpatch.agent

import android.content.Context
import android.content.SharedPreferences
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Local, crash-safe enrollment state. The agent secret is the only credential
 * held on the device; it is never sent anywhere except to the server it was
 * issued by and never included in logs.
 */
object AgentConfig {
    private const val PREFS = "openpatch-agent"

    fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun serverUrl(context: Context): String = prefs(context).getString("server_url", "").orEmpty()
    fun token(context: Context): String = prefs(context).getString("token", "").orEmpty()
    fun secret(context: Context): String = prefs(context).getString("secret", "").orEmpty()
    fun nodeId(context: Context): String = prefs(context).getString("node_id", "").orEmpty()
    fun hostname(context: Context): String = prefs(context).getString("hostname", "").orEmpty()
    fun enrolled(context: Context): Boolean =
        secret(context).isNotEmpty() && serverUrl(context).isNotEmpty()

    fun saveEnrollment(context: Context, serverUrl: String, secret: String, nodeId: String, hostname: String) {
        prefs(context).edit()
            .putString("server_url", serverUrl.trimEnd('/'))
            .putString("secret", secret)
            .putString("node_id", nodeId)
            .putString("hostname", hostname)
            .putLong("enrolled_at", System.currentTimeMillis())
            .apply()
    }

    fun clear(context: Context) {
        prefs(context).edit().clear().apply()
    }

    fun stopRequested(context: Context): Boolean = prefs(context).getBoolean("stop_requested", false)
    fun setStopRequested(context: Context, stop: Boolean) {
        prefs(context).edit().putBoolean("stop_requested", stop).apply()
    }

    fun note(context: Context, message: String) {
        val stamp = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        prefs(context).edit()
            .putString("last_log", "$stamp  $message\n" + prefs(context).getString("last_log", "").orEmpty().take(6000))
            .putLong("last_activity", System.currentTimeMillis())
            .apply()
    }

    fun setLastError(context: Context, message: String?) {
        prefs(context).edit().putString("last_error", message.orEmpty()).apply()
    }

    fun setSync(context: Context, heartbeatAt: Long? = null, inventoryAt: Long? = null) {
        val edit = prefs(context).edit()
        heartbeatAt?.let { edit.putLong("last_heartbeat", it) }
        inventoryAt?.let { edit.putLong("last_inventory", it) }
        edit.apply()
    }

    fun lastHeartbeat(context: Context): Long = prefs(context).getLong("last_heartbeat", 0)
    fun lastInventory(context: Context): Long = prefs(context).getLong("last_inventory", 0)
    fun lastActivity(context: Context): Long = prefs(context).getLong("last_activity", 0)
    fun lastError(context: Context): String = prefs(context).getString("last_error", "").orEmpty()
    fun log(context: Context): String = prefs(context).getString("last_log", "").orEmpty()

    // Marker for an APK install handed to PackageInstaller and not yet reported.
    // If the agent updates itself, Android kills this process before the result
    // broadcast arrives, so the next process start reconciles it from here.
    fun setPendingInstall(context: Context, taskId: String, packageName: String, at: Long) {
        prefs(context).edit()
            .putString("pending_install_task", taskId)
            .putString("pending_install_package", packageName)
            .putLong("pending_install_at", at)
            .apply()
    }

    fun clearPendingInstall(context: Context) {
        prefs(context).edit()
            .remove("pending_install_task")
            .remove("pending_install_package")
            .remove("pending_install_at")
            .apply()
    }

    fun pendingInstallTask(context: Context): String = prefs(context).getString("pending_install_task", "").orEmpty()
    fun pendingInstallPackage(context: Context): String = prefs(context).getString("pending_install_package", "").orEmpty()
    fun pendingInstallAt(context: Context): Long = prefs(context).getLong("pending_install_at", 0)
}
