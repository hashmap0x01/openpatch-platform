package dev.openpatch.agent

import android.app.admin.DeviceAdminReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent

/**
 * Device administrator. Enrolling it lets the operator enforce a secure lock
 * screen and use Android's remote wipe if the device is lost. Remote commands
 * are intentionally not accepted from the network by this build.
 */
class DeviceProtectionReceiver : DeviceAdminReceiver() {
    companion object {
        fun component(context: Context): ComponentName =
            ComponentName(context, DeviceProtectionReceiver::class.java)
    }

    override fun onEnabled(context: Context, intent: Intent) {
        AgentConfig.note(context, "Device administrator enabled")
    }

    override fun onDisabled(context: Context, intent: Intent) {
        AgentConfig.note(context, "Device administrator disabled")
    }
}
