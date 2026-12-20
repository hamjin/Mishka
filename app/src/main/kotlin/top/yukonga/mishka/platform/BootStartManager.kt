package top.yukonga.mishka.platform

import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import android.util.Log
import top.yukonga.mishka.R
import top.yukonga.mishka.service.BootReceiver

class BootStartManager(private val context: PlatformContext) {

    private val bootReceiver = ComponentName(context, BootReceiver::class.java)

    fun setEnabled(enabled: Boolean) {
        val pm = context.packageManager
        pm.setComponentEnabledSetting(
            bootReceiver,
            if (enabled) PackageManager.COMPONENT_ENABLED_STATE_ENABLED
            else PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
            PackageManager.DONT_KILL_APP,
        )
    }

    fun isEnabled(): Boolean {
        val pm = context.packageManager
        return pm.getComponentEnabledSetting(bootReceiver) == PackageManager.COMPONENT_ENABLED_STATE_ENABLED
    }

    // HyperOS 在投递 BOOT_COMPLETED 前独立检查后台自启动权限，启用组件无法代替这项授权。
    private val autoStartSettings by lazy {
        Intent("miui.intent.action.OP_AUTO_START")
            .setPackage("com.miui.securitycenter")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            .takeIf { it.resolveActivity(context.packageManager) != null }
    }

    fun hasSystemAutoStartSettings(): Boolean = autoStartSettings != null

    fun openSystemAutoStartSettings() {
        val intent = autoStartSettings ?: return
        try {
            context.startActivity(intent)
        } catch (e: RuntimeException) {
            Log.w("BootStartManager", "Cannot open system autostart settings", e)
            val details = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            runCatching { context.startActivity(details) }
                .onFailure { showToast(context.getString(R.string.settings_system_autostart_summary), long = true) }
        }
    }
}

internal fun PlatformContext.bootCount(): Int =
    runCatching { Settings.Global.getInt(contentResolver, Settings.Global.BOOT_COUNT, -1) }.getOrDefault(-1)

internal fun rebootedSince(previous: Int, current: Int): Boolean =
    previous >= 0 && current >= 0 && previous != current

// ROOT 重连可能只是在清理上次开机残留的进程记录，不能把它当作一次真正的启动。
internal fun ProxyServiceStatus.canRestore(wasRunning: Boolean, enabled: Boolean): Boolean =
    wasRunning && enabled && when (state) {
        ProxyState.Stopped, ProxyState.Error -> true
        ProxyState.Starting -> attachOnly
        ProxyState.Running, ProxyState.Stopping -> false
    }
