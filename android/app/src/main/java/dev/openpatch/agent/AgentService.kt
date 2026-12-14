package dev.openpatch.agent

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.os.IBinder
import android.provider.Settings
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Foreground endpoint agent. It heartbeats, reports inventory and hardening
 * checks, and processes server tasks. Android system updates cannot be
 * installed silently without device-owner provisioning, so those tasks open
 * the system update screen and report that honestly; APK artifacts can be
 * installed through PackageInstaller with the user's approval.
 */
class AgentService : Service() {
    companion object {
        const val ACTION_STOP = "dev.openpatch.agent.STOP"
        const val ACTION_SYNC = "dev.openpatch.agent.SYNC"
        private const val CHANNEL = "openpatch-agent"
        private const val INSTALL_CHANNEL = "openpatch-install"
        private const val NOTIFICATION_ID = 4101
        private const val INSTALL_NOTIFICATION_ID = 4102
        private const val INSTALL_RESULT = "dev.openpatch.agent.INSTALL_RESULT"
        private const val POLL_SECONDS = 60L
        private const val INVENTORY_INTERVAL_MS = 30L * 60L * 1000L
    }

    @Volatile private var running = false
    private var worker: Thread? = null

    private val installReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val taskId = intent.getStringExtra("task_id").orEmpty()
            val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
            val message = (intent.getCharSequenceExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)?.toString()
                ?: intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)).orEmpty()
            if (taskId.isBlank()) return
            if (status == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                // -1 is not a failure: PackageInstaller hands back the
                // confirmation Intent the device user has to accept. Launch it
                // and wait; the final SUCCESS/FAILURE arrives on this receiver.
                val confirm = if (Build.VERSION.SDK_INT >= 33) {
                    intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                }
                if (confirm != null) {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    // Android 10+ rejects activity starts from a background
                    // service (even a foreground one), so this only opens the
                    // confirmation when the app is visible or on older
                    // releases. The notification below is the allowed path.
                    runCatching { startActivity(confirm) }
                    notifyInstallConfirmation(taskId, confirm)
                    AgentConfig.note(this@AgentService, "Waiting for the install confirmation (notification or installer screen)")
                }
                return
            }
            val installed = status == PackageInstaller.STATUS_SUCCESS
            AgentConfig.clearPendingInstall(this@AgentService)
            Thread {
                runCatching {
                    AgentApi.report(
                        this@AgentService,
                        taskId,
                        if (installed) "succeeded" else "failed",
                        if (installed) 0 else 1,
                        if (installed) "APK installed through PackageInstaller" else "Install status $status: $message",
                    )
                    AgentConfig.note(
                        this@AgentService,
                        if (installed) "Managed APK installed" else "Managed APK install failed: $message",
                    )
                }.onFailure { AgentConfig.note(this@AgentService, "Could not report install result: ${it.message}") }
            }.start()
        }
    }

    override fun onCreate() {
        super.onCreate()
        createChannel()
        val filter = IntentFilter(INSTALL_RESULT)
        if (Build.VERSION.SDK_INT >= 33) {
            // PackageInstaller and the system installer UI send the result
            // broadcast, so the receiver must accept other apps' broadcasts;
            // the PendingIntent targets this package explicitly.
            registerReceiver(installReceiver, filter, RECEIVER_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(installReceiver, filter)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            AgentConfig.setStopRequested(this, true)
            running = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        if (!AgentConfig.enrolled(this)) {
            stopSelf()
            return START_NOT_STICKY
        }
        AgentConfig.setStopRequested(this, false)
        startForeground(NOTIFICATION_ID, notification("Starting endpoint protection"))
        if (worker?.isAlive != true) {
            running = true
            worker = Thread({ loop() }, "openpatch-agent").also { it.start() }
        }
        if (intent?.action == ACTION_SYNC) {
            Thread { syncOnce(); handleTasks() }.start()
        }
        return START_STICKY
    }

    private fun loop() {
        var first = true
        while (running && AgentConfig.enrolled(this) && !AgentConfig.stopRequested(this)) {
            reconcilePendingInstall()
            syncOnce()
            handleTasks()
            if (first) {
                first = false
                try {
                    val inventory = DeviceScan.collect(this)
                    AgentApi.inventory(this, inventory)
                    AgentConfig.setSync(this, inventoryAt = System.currentTimeMillis())
                    AgentConfig.note(this, "Inventory and hardening checks sent")
                } catch (error: Exception) {
                    AgentConfig.setLastError(this, error.message)
                    AgentConfig.note(this, "Inventory failed: ${error.message}")
                }
                updateNotification("Inventory reported")
            } else if (System.currentTimeMillis() - AgentConfig.lastInventory(this) > INVENTORY_INTERVAL_MS) {
                try {
                    val inventory = DeviceScan.collect(this)
                    AgentApi.inventory(this, inventory)
                    AgentConfig.setSync(this, inventoryAt = System.currentTimeMillis())
                    AgentConfig.note(this, "Scheduled inventory sent")
                } catch (error: Exception) {
                    AgentConfig.note(this, "Scheduled inventory failed: ${error.message}")
                }
            }
            var slept = 0L
            while (running && slept < POLL_SECONDS * 1000) {
                Thread.sleep(1000)
                slept += 1000
                if (AgentConfig.stopRequested(this)) break
            }
        }
    }

    private fun syncOnce() {
        try {
            val response = AgentApi.heartbeat(this)
            AgentConfig.setSync(this, heartbeatAt = System.currentTimeMillis())
            AgentConfig.setLastError(this, null)
            val pending = response.optInt("pending_patches", 0)
            AgentConfig.note(this, "Heartbeat accepted · $pending pending patch${if (pending == 1) "" else "es"}")
            updateNotification("Connected · ${timestamp()}")
        } catch (error: Exception) {
            AgentConfig.setLastError(this, error.message)
            AgentConfig.note(this, "Heartbeat failed: ${error.message}")
            updateNotification("Reconnecting · ${error.message?.take(60)}")
        }
    }

    private fun handleTasks() {
        val tasks = try {
            AgentApi.tasks(this)
        } catch (error: Exception) {
            AgentConfig.setLastError(this, error.message)
            return
        }
        for (index in 0 until tasks.length()) {
            val task = tasks.optJSONObject(index) ?: continue
            val id = task.optString("id")
            val kind = task.optString("kind")
            val packageName = task.optString("package_name")
            val fileName = task.optString("file_name")
            val downloadUrl = task.optString("download_url")
            when (kind) {
                "DOWNLOAD_PATCH" -> {
                    if (downloadUrl.isNotEmpty()) {
                        runCatching {
                            val target = File(cacheDir, "patches/${sanitize(fileName.ifBlank { "$id.bin" })}")
                            AgentApi.download(this, downloadUrl, target)
                            AgentApi.report(this, id, "succeeded", 0, "Downloaded ${target.name} (${target.length()} bytes)")
                            AgentConfig.note(this, "Downloaded ${target.name}")
                        }.onFailure {
                            runCatching { AgentApi.report(this, id, "failed", 1, "Download failed: ${it.message}") }
                        }
                    }
                }
                "INSTALL_PATCH" -> {
                    if (downloadUrl.isNotEmpty() && fileName.endsWith(".apk", ignoreCase = true)) {
                        installApk(id, packageName, downloadUrl, fileName)
                    } else {
                        openSystemUpdate()
                        runCatching {
                            AgentApi.report(
                                this, id, "failed", 20,
                                "Android does not allow silent system updates for a normal app. " +
                                    "Opened Settings → System update for $packageName. " +
                                    "Silent installation requires Android Enterprise device-owner provisioning.",
                            )
                        }
                        AgentConfig.note(this, "Opened the system update screen for $packageName")
                    }
                }
                "ROLLBACK_PATCH" -> {
                    runCatching { AgentApi.report(this, id, "failed", 21, "Rollback is not supported by the Android agent") }
                }
            }
        }
    }

    // Android kills the agent process when it replaces its own package, so the
    // PackageInstaller result broadcast can be lost. Reconcile from the marker
    // the install left behind: if the package was updated after it was set,
    // report success; if nothing happened for long enough, report failure.
    private fun reconcilePendingInstall() {
        val taskId = AgentConfig.pendingInstallTask(this)
        if (taskId.isEmpty()) return
        val pkg = AgentConfig.pendingInstallPackage(this)
        val at = AgentConfig.pendingInstallAt(this)
        val updated = runCatching {
            packageManager.getPackageInfo(pkg, 0).lastUpdateTime >= at
        }.getOrDefault(false)
        if (updated) {
            AgentConfig.clearPendingInstall(this)
            runCatching {
                AgentApi.report(
                    this, taskId, "succeeded", 0,
                    "APK installed through PackageInstaller (confirmed after the agent restarted)",
                )
                AgentConfig.note(this, "Managed APK installed")
            }.onFailure { AgentConfig.note(this, "Could not report install result: ${it.message}") }
            return
        }
        if (at > 0 && System.currentTimeMillis() - at > 15 * 60 * 1000L) {
            AgentConfig.clearPendingInstall(this)
            runCatching {
                AgentApi.report(
                    this, taskId, "failed", 24,
                    "Install did not complete: no confirmation was received and $pkg was not updated",
                )
                AgentConfig.note(this, "Managed APK install was not confirmed")
            }.onFailure { AgentConfig.note(this, "Could not report install result: ${it.message}") }
        }
    }

    private fun installApk(taskId: String, packageName: String, downloadUrl: String, fileName: String) {
        if (!packageManager.canRequestPackageInstalls()) {
            openUnknownSourcesSettings()
            runCatching {
                AgentApi.report(
                    this, taskId, "failed", 22,
                    "This agent is not allowed to install apps. Allow installs for OpenPatch Agent, then push the patch again.",
                )
            }
            AgentConfig.note(this, "APK install blocked: allow unknown sources for this app")
            return
        }
        try {
            val target = File(cacheDir, "patches/${sanitize(fileName)}")
            AgentApi.download(this, downloadUrl, target)
            val installer = packageManager.packageInstaller
            val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            // Leave appPackageName unset: the package is read from the APK
            // manifest, and an empty string is not a valid package name on
            // newer Android releases.
            val sessionId = installer.createSession(params)
            installer.openSession(sessionId).use { session ->
                target.inputStream().use { input ->
                    session.openWrite("openpatch.apk", 0, target.length()).use { output ->
                        input.copyTo(output)
                        session.fsync(output)
                    }
                }
                val intent = Intent(INSTALL_RESULT).setPackage(packageName).putExtra("task_id", taskId)
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
                val pending = PendingIntent.getBroadcast(this, taskId.hashCode(), intent, flags)
                if (packageName.isNotEmpty()) {
                    AgentConfig.setPendingInstall(this, taskId, packageName, System.currentTimeMillis())
                }
                session.commit(pending.intentSender)
            }
            AgentConfig.note(this, "Asked Android to install ${target.name}")
        } catch (error: Exception) {
            AgentConfig.clearPendingInstall(this)
            runCatching { AgentApi.report(this, taskId, "failed", 23, "APK install failed: ${error.message}") }
            AgentConfig.note(this, "APK install failed: ${error.message}")
        }
    }

    private fun openSystemUpdate() {
        val intent = Intent("android.settings.SYSTEM_UPDATE_SETTINGS")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching { startActivity(intent) }.onFailure {
            runCatching {
                startActivity(Intent(Settings.ACTION_DEVICE_INFO_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
        }
    }

    private fun openUnknownSourcesSettings() {
        val intent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        runCatching { startActivity(intent) }
    }

    private fun sanitize(name: String): String =
        name.replace(Regex("[^A-Za-z0-9._-]"), "_").take(120).ifBlank { "artifact.bin" }

    private fun timestamp(): String =
        SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())

    // A notification PendingIntent is a user-initiated launch, so it is not
    // subject to the background activity start block that stops a foreground
    // service from opening the system installer confirmation itself.
    private fun notifyInstallConfirmation(taskId: String, confirm: Intent) {
        val pending = PendingIntent.getActivity(
            this, taskId.hashCode(), confirm,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, INSTALL_CHANNEL)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notification = builder
            .setSmallIcon(R.drawable.ic_launcher)
            .setContentTitle("Confirm app install")
            .setContentText("Tap to approve the managed APK install")
            .setContentIntent(pending)
            .setAutoCancel(true)
            .build()
        runCatching {
            getSystemService(NotificationManager::class.java).notify(INSTALL_NOTIFICATION_ID, notification)
        }
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(CHANNEL, "Endpoint protection", NotificationManager.IMPORTANCE_LOW).apply {
            description = "Shows whether this device is connected to its OpenPatch server."
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
        val install = NotificationChannel(INSTALL_CHANNEL, "Install confirmation", NotificationManager.IMPORTANCE_HIGH).apply {
            description = "Asks you to approve a managed APK update."
        }
        manager.createNotificationChannel(install)
    }

    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_launcher)
            .setContentTitle("OpenPatch Agent")
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(text: String) {
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, notification(text))
        }
    }

    override fun onDestroy() {
        running = false
        runCatching { unregisterReceiver(installReceiver) }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
