package top.yukonga.mishka.service

import android.app.NotificationManager
import android.content.Context
import android.os.SystemClock
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import top.yukonga.mishka.R
import top.yukonga.mishka.data.api.MihomoConnectionManager
import top.yukonga.mishka.domain.model.TrafficData
import top.yukonga.mishka.platform.PlatformStorage
import top.yukonga.mishka.platform.StorageKeys
import top.yukonga.mishka.platform.TunMode
import top.yukonga.mishka.util.FormatUtils

class DynamicNotificationManager(
    private val context: Context,
    private val scope: CoroutineScope,
    private val connectionManager: MihomoConnectionManager,
) {

    private var trafficJob: Job? = null

    @Synchronized
    fun startOrFallbackStatic(storage: PlatformStorage, tunMode: TunMode) {
        stop()
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val mode = context.getString(
            when (tunMode) {
                TunMode.Vpn -> R.string.settings_tun_mode_vpn
                TunMode.RootTun -> R.string.settings_tun_mode_root_tun
                TunMode.RootTproxy -> R.string.settings_tun_mode_root_tproxy
            }
        )
        // WS 首帧可能迟到或不可用，先让前台通知离开「启动中」。
        runCatching {
            val notification = NotificationHelper.buildRunningNotification(context, mode)
            manager.notify(NotificationHelper.NOTIFICATION_ID_VPN, notification)
        }.onFailure { Log.w(TAG, "Static notify failed", it) }

        if (storage.getString(StorageKeys.DYNAMIC_NOTIFICATION, "true") == "false") return
        val profileName = storage.getString(StorageKeys.ACTIVE_PROFILE_NAME, "Mishka")
        trafficJob = scope.launch {
            // null 也要参与切换，关闭 client 本身不能终止旧 WS 的重连循环。
            connectionManager.repository.collectLatest { repo ->
                if (repo == null) return@collectLatest
                val updates = TrafficNotificationUpdates(profileName, mode) { title, content ->
                    val notification = NotificationHelper.buildDynamicNotification(context, title, content)
                    manager.notify(NotificationHelper.NOTIFICATION_ID_VPN, notification)
                }
                repo.trafficFlow().collect { traffic ->
                    // 关闭开关与最后一帧可能并发，旧帧不能覆盖刚发布的静态通知。
                    synchronized(this@DynamicNotificationManager) {
                        if (!isActive || connectionManager.repository.value !== repo) return@collect
                        runCatching { updates.update(SystemClock.elapsedRealtime(), traffic) }
                            .onFailure { Log.w(TAG, "Dynamic notify failed", it) }
                    }
                }
            }
        }
    }

    @Synchronized
    fun stop() {
        trafficJob?.cancel()
        trafficJob = null
    }

    companion object {
        private const val TAG = "DynamicNotification"
    }
}

/** 每个订阅流单独计时，重启或重新打开开关后首帧立即显示。 */
internal class TrafficNotificationUpdates(
    private val profileName: String,
    private val mode: String,
    private val post: (title: String, content: String) -> Unit,
) {
    private var lastCheckAt: Long? = null
    private var lastTitle: String? = null
    private var lastContent: String? = null

    fun update(now: Long, traffic: TrafficData) {
        val previous = lastCheckAt
        if (previous != null && now - previous < NOTIFY_INTERVAL_MS) return
        lastCheckAt = now
        val title = "$profileName • " +
                "${FormatUtils.formatBytes(traffic.upTotal)}↑ ${FormatUtils.formatBytes(traffic.downTotal)}↓"
        val content = "${FormatUtils.formatSpeed(traffic.up)}↑ ${FormatUtils.formatSpeed(traffic.down)}↓ · $mode"
        if (title == lastTitle && content == lastContent) return

        // 仅记住已成功发布的内容，瞬时通知异常后相同的下一帧仍可重试。
        post(title, content)
        lastTitle = title
        lastContent = content
    }

    private companion object {
        const val NOTIFY_INTERVAL_MS = 5_000L
    }
}
