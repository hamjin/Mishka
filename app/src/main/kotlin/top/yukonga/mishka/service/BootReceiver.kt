package top.yukonga.mishka.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import top.yukonga.mishka.platform.ProxyServiceController

/**
 * 开机/升级自动重启接收器。开关由 BootStartManager 控制 enabled/disabled 状态。
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED -> ProxyServiceController(context).restoreAfterBoot()
        }
    }
}

internal enum class RestoreAttempt(val delayMs: Long) {
    Initial(0), FirstRetry(3_000), LastRetry(10_000);

    fun next(): RestoreAttempt? = entries.getOrNull(ordinal + 1)
}

internal fun shouldClearRunning(explicitStop: Boolean, shuttingDown: Boolean, attachOnly: Boolean): Boolean =
    explicitStop || (!shuttingDown && !attachOnly)
