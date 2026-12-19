package top.yukonga.mishka.service

import android.content.Context
import android.provider.Settings
import android.util.Log
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import top.yukonga.mishka.R
import top.yukonga.mishka.data.repository.SubscriptionRepositoryImpl
import top.yukonga.mishka.platform.AppListProvider
import top.yukonga.mishka.platform.PhysicalNetwork
import top.yukonga.mishka.platform.PlatformStorage
import top.yukonga.mishka.platform.ProxyServiceBridge
import top.yukonga.mishka.platform.ProxyServiceStatus
import top.yukonga.mishka.platform.ProxyState
import top.yukonga.mishka.platform.StartupProgress
import top.yukonga.mishka.platform.StartupStage
import top.yukonga.mishka.platform.StorageKeys
import top.yukonga.mishka.platform.SystemDnsObserver
import top.yukonga.mishka.platform.TunMode
import top.yukonga.mishka.platform.validRootInterface
import top.yukonga.mishka.viewmodel.AppProxyMode
import java.io.File
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.util.UUID

/** 仅由服务的串行命令队列持有。停止先等启动任务退出，再回收独立进程和规则。 */
internal class RootSession(
    private val context: Context,
    private val storage: PlatformStorage,
    private val repository: SubscriptionRepositoryImpl,
) {
    private val marker = marker(context)
    private val appUid = context.applicationInfo.uid
    private var runnerPid = 0

    // app 进程被回收后，重连必须使用实际启动时的端口、UID 和订阅版本。
    @Serializable
    private data class Owner(
        val token: String,
        val boot: Int,
        val subscription: String,
        val revision: String,
        val controller: String,
        val mode: TunMode,
        val dnsPort: Int,
        val tether: RootTetherHijacker.Mode,
        val interfaces: List<String>,
        val tproxy: Boolean,
        val ipv6: Boolean,
        val appMode: AppProxyMode,
        val selected: Set<Int>,
        val startTime: Long,
        val ipv4Rules: TproxyRules = TproxyRules.Standard,
        val ipv6Rules: TproxyRules = TproxyRules.Standard,
    )

    @Serializable
    private data class Progress(
        @SerialName("Stage") val stage: Int,
        @SerialName("Detail") val detail: String,
        @SerialName("Current") val current: Int,
        @SerialName("Total") val total: Int,
    )

    private fun directory(owner: Owner): File {
        val token = UUID.fromString(owner.token)
        val dir = File(context.noBackupFilesDir.canonicalFile, "root-$token")
        require(dir.canonicalFile == dir)
        return dir
    }

    private fun readOwner(): Owner = Json.decodeFromString(marker.readText())
    private fun bootCount() = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, -1)
    private fun rebooted(owner: Owner) = bootCount().let { it >= 0 && owner.boot >= 0 && it != owner.boot }
    private fun tetherMode() = RootTetherHijacker.Mode.from(storage.getString(StorageKeys.ROOT_TETHER_MODE, "bypass"))
    private fun interfaces() = RootTetherHijacker.parseInterfaces(
        storage.getString(StorageKeys.ROOT_TETHER_IFACES, RootTetherHijacker.DEFAULT_IFACES)
    )

    suspend fun start(mode: TunMode, subscription: String, session: ConfigGenerator.SessionConfig): ProxyServiceStatus {
        check(RootHelper.hasRootAccess()) { context.getString(R.string.error_root_failed) }
        val appMode = AppProxyMode.entries.firstOrNull { it.name == storage.getString(StorageKeys.APP_PROXY_MODE, "") }
            ?: AppProxyMode.AllowAll
        val selected = AppListProvider(context).resolveUids(storage.getStringSet(StorageKeys.APP_PROXY_PACKAGES, emptySet())) - appUid - 0
        check(appMode != AppProxyMode.AllowSelected || selected.isNotEmpty()) { context.getString(R.string.error_vpn_no_selected_apps) }
        val tether = tetherMode()
        val isTproxy = mode == TunMode.RootTproxy
        val needsTproxy = isTproxy || tether == RootTetherHijacker.Mode.PROXY
        val performance = isTproxy && storage.getString(StorageKeys.ROOT_TPROXY_PERFORMANCE_MODE, "false") == "true"
        val ipv6Requested = storage.getString(StorageKeys.VPN_ALLOW_IPV6, "false") == "true"
        val ipv4Rules = if (needsTproxy) {
            RootTetherHijacker.probeTproxyRules(ipv6 = false, performanceMode = performance)
        } else null
        val tproxy = ipv4Rules != null
        storage.putString(StorageKeys.ROOT_TPROXY_KERNEL_CAPABLE, if (needsTproxy) tproxy.toString() else "")
        check(!isTproxy || tproxy) { context.getString(R.string.error_tproxy_unsupported) }

        // runner 的监听地址、AAAA 应答与接管规则必须使用同一份探测结果，不能改写 VPN 共用偏好。
        val ipv6Rules = if (isTproxy) {
            RootTetherHijacker.probeTproxyRules(ipv6 = true, performanceMode = performance && ipv6Requested)
        } else null
        val ipv6 = useIpv6(mode, ipv6Requested, ipv6Rules)
        if (isTproxy) {
            storage.putString(StorageKeys.ROOT_TPROXY_IPV6_CAPABLE, (ipv6Rules != null).toString())
            val accelerated = ipv4Rules == TproxyRules.Performance && (!ipv6 || ipv6Rules == TproxyRules.Performance)
            storage.putString(StorageKeys.ROOT_TPROXY_PERFORMANCE_CAPABLE, if (performance) accelerated.toString() else "")
        }

        val revision = File(session.workDir)
        val owner = Owner(
            UUID.randomUUID().toString(), bootCount(), subscription, revision.name, session.externalController,
            mode, RootDnsApplier.allocatePort(), tether, interfaces(), tproxy,
            ipv6, appMode, selected, System.currentTimeMillis(),
            ipv4Rules ?: TproxyRules.Standard, ipv6Rules ?: TproxyRules.Standard,
        )
        val device = if (mode == TunMode.RootTun) storage.getString(StorageKeys.ROOT_TUN_DEVICE, "Mishka") else ""
        if (mode == TunMode.RootTun) require(validRootInterface(device)) { "Invalid TUN device" }
        require(owner.interfaces.all(::validRootInterface)) { "Invalid tether interface" }

        val dir = directory(owner)
        val work = File(dir, "profile")
        val geo = File(dir, "geo")
        currentCoroutineContext().ensureActive()
        ProfileFileOps.writeAtomically(marker, Json.encodeToString(owner))
        check(work.mkdirs() && geo.mkdir())
        ProfileFileOps.copyProfile(revision, work)
        ProfileFileOps.snapshotGeodata(revision, work)
        // GeoSite 自动更新会原地替换文件，不能让特权进程改写 app 共用库。
        for (file in ProfileFileOps.getGeodataDir(context).listFiles().orEmpty()) {
            if (Files.isRegularFile(file.toPath(), NOFOLLOW_LINKS)) file.copyTo(File(geo, file.name))
        }
        val config = ConfigGenerator.RootConfig(
            appUid, device, storage.getString(StorageKeys.ROOT_TUN_JUMBO_MTU, "true") == "true", owner.ipv6,
            includeUid = if (appMode == AppProxyMode.AllowSelected) selected.toList() else emptyList(),
            excludeUid = tunExcludedUids(appUid, appMode, selected),
            routeExclude = IptablesIntranet.V4 + if (owner.ipv6) IptablesIntranet.V6 else emptyList(),
            table = RuntimeOverrideBuilder.ROOT_TUN_TABLE,
            ruleIndex = RuntimeOverrideBuilder.ROOT_TUN_RULE_INDEX,
            tproxyPort = if (tproxy) RootTproxyApplier.TPROXY_PORT else 0,
            dnsPort = owner.dnsPort,
            geoDir = geo.path,
        )
        val request = ConfigGenerator.RootRequest(
            session.copy(workDir = work.path, profileEgress = "@mishka-root-profile-${owner.token}"), config,
        )
        // 输出文件预先由 app 创建，runner 只截断写，保留 app 的属主和 SELinux 标签。
        for (name in listOf("pid", "progress", "ready.part", "failure", "mihomo.log")) check(File(dir, name).createNewFile())
        ProfileFileOps.writeAtomically(File(dir, "request"), ConfigGenerator.encode(request))
        currentCoroutineContext().ensureActive()
        RootDnsApplier.prepare(owner.interfaces)
        currentCoroutineContext().ensureActive()
        ProxyServiceBridge.updateStartupProgress(StartupProgress(StartupStage.StartingCore))
        val runner = File(context.applicationInfo.nativeLibraryDir, "libmihomo_runner.so")
        check(runner.canExecute()) { "Missing ROOT runner" }
        runnerPid = RootHelper.startRunner(runner.path, dir.path)
        var polls = 0
        while (true) {
            delay(200)
            val failure = File(dir, "failure")
            if (failure.length() > 0) error(failure.readText())
            val result = result(dir)
            if (result != null) {
                check(RootHelper.isRunner(runnerPid, dir.path)) { "Unexpected ROOT runner identity" }
                return activate(owner, result, attach = false)
            }
            if (++polls % 10 == 0 && !RootHelper.isRunner(runnerPid, dir.path)) {
                error(failure.readText().ifBlank { context.getString(R.string.error_root_start_failed) })
            }
            // 正在截断重写的进度文件由下一轮重读。
            val progress = runCatching { Json.decodeFromString<Progress>(File(dir, "progress").readText()) }.getOrNull()
            if (progress != null) StartupStage.entries.getOrNull(progress.stage)?.let {
                ProxyServiceBridge.updateStartupProgress(StartupProgress(it, progress.detail, progress.current, progress.total))
            }
        }
    }

    private fun result(dir: File): ConfigGenerator.SessionResult? =
        File(dir, "ready").takeIf { it.isFile }?.let { ConfigGenerator.decodeResult(it.readText()) }

    suspend fun attach(subscription: String, mode: TunMode): ProxyServiceStatus? {
        if (!marker.isFile) return null
        val owner = readOwner()
        if (rebooted(owner) || owner.subscription != subscription || owner.mode != mode ||
            owner.tether != tetherMode() || owner.interfaces != interfaces()
        ) return null
        val dir = directory(owner)
        runnerPid = File(dir, "pid").takeIf { it.isFile }?.readText()?.trim()?.toIntOrNull() ?: return null
        if (!RootHelper.isRunner(runnerPid, dir.path)) return null
        val result = result(dir) ?: return null
        return activate(owner, result, attach = true)
    }

    private suspend fun activate(owner: Owner, result: ConfigGenerator.SessionResult, attach: Boolean): ProxyServiceStatus {
        val status = ProxyServiceStatus(
            ProxyState.Running, result.secret, owner.controller, tunMode = owner.mode, startTime = owner.startTime,
            profileEgress = result.profileEgress, profileTrustCertificates = result.trustCertificates,
        )
        check(controller(status)) { "ROOT controller or DNS unavailable" }
        currentCoroutineContext().ensureActive()
        ProxyServiceBridge.updateStartupProgress(StartupProgress(StartupStage.ApplyingRules))
        if (owner.mode == TunMode.RootTproxy) {
            RootTproxyApplier.apply(
                appUid, owner.selected, owner.appMode, owner.interfaces, owner.ipv6, owner.ipv4Rules, owner.ipv6Rules,
            )
        } else if (!attach || storage.getString(StorageKeys.ROOT_ATTACH_FORCE_REAPPLY, "false") == "true" ||
            !RootTetherHijacker.anyRulesPresent()
        ) {
            if (attach) check(RootTetherHijacker.teardown()) { "Cannot reset tether rules" }
            RootTetherHijacker.apply(owner.tether, owner.interfaces, owner.tproxy, owner.ipv6)
        }
        currentCoroutineContext().ensureActive()
        val proxy = owner.mode == TunMode.RootTproxy || owner.tether == RootTetherHijacker.Mode.PROXY
        RootDnsApplier.apply(appUid, if (proxy) owner.interfaces else emptyList(), owner.interfaces, owner.dnsPort)
        check(controller(status)) { "ROOT DNS unavailable after routing" }
        return status
    }

    suspend fun monitor(status: ProxyServiceStatus) = coroutineScope {
        launch {
            SystemDnsObserver(context).observe().collect { network ->
                if (!controller(status, network)) Log.w(TAG, "Failed to update ROOT system DNS")
            }
        }
        while (true) {
            delay(5000)
            if (!controller(status)) {
                delay(1000)
                if (!controller(status)) error(context.getString(R.string.error_root_stopped))
            }
        }
    }

    // 代理仓库只在 Running 后可用。启动握手必须禁用系统代理与重定向，避免把凭据发到其他入口。
    private fun controller(status: ProxyServiceStatus, network: PhysicalNetwork? = null): Boolean {
        val conn = URL("http://${status.externalController}/dns/root").openConnection(Proxy.NO_PROXY) as HttpURLConnection
        return try {
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 1500
            conn.readTimeout = 2500
            conn.setRequestProperty("Authorization", "Bearer ${status.secret}")
            if (network != null) {
                conn.requestMethod = "PUT"
                conn.doOutput = true
                conn.outputStream.use { it.write(Json.encodeToString(network).toByteArray()) }
            }
            conn.responseCode == 204
        } catch (_: java.io.IOException) {
            false
        } finally {
            conn.disconnect()
        }
    }

    suspend fun stop() {
        if (!marker.isFile) return
        val owner = readOwner()
        val dir = directory(owner)
        if (!rebooted(owner)) {
            // 尚未 exec 的进程失去请求后无法启动；已经读到请求的进程一定已登记 PID。
            File(dir, "request").delete()
            val pid = runnerPid.takeIf { it > 1 } ?: File(dir, "pid").takeIf { it.isFile }?.readText()?.trim()?.toIntOrNull()
            if (pid != null) check(RootHelper.stopRunner(pid, dir.path)) { "Cannot stop ROOT runner" }
            runnerPid = 0
            val dataClean = if (owner.mode == TunMode.RootTproxy) RootTproxyApplier.teardown() else RootTetherHijacker.teardown()
            val dnsClean = RootDnsApplier.teardown()
            check(dataClean && dnsClean) { "Failed to remove ROOT routing" }
        }
        if (dir.exists()) {
            if (File(dir, "ready").length() > 0) {
                try {
                    syncCache(owner, File(dir, "profile"))
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Log.w(TAG, "Could not save ROOT caches", e)
                }
            }
            check(RootHelper.rmRfAsRoot(dir.path)) { "Cannot release ROOT sandbox" }
        }
        check(marker.delete()) { "Cannot clear ROOT session" }
    }

    private suspend fun syncCache(owner: Owner, work: File) = repository.withProfileLock {
        // 只写回启动时那一版。运行期间若订阅已更新，新版本由 ProfileRevision 按来源迁移。
        val cache = ProfileFileOps.profileDir(context, "profile-cache", owner.subscription)
        val dest = File(cache, UUID.fromString(owner.revision).toString())
        if (!dest.isDirectory || dest.canonicalFile != dest || repository.queryImported(owner.subscription) == null) return@withProfileLock
        val pairs = work.walkTopDown().onEnter { !Files.isSymbolicLink(it.toPath()) }.mapNotNull { file ->
            if (!Files.isRegularFile(file.toPath(), NOFOLLOW_LINKS)) return@mapNotNull null
            val rel = file.relativeTo(work).invariantSeparatorsPath
            if (rel == "config.yaml" || rel == ".revision" || rel.substringBefore('/') == ".mishka") return@mapNotNull null
            file.path to File(dest, rel).path
        }.toList()
        if (!RootHelper.syncRegularFiles(appUid, work.path, dest.path, pairs)) Log.w(TAG, "Incomplete ROOT cache sync")
    }

    companion object {
        private const val TAG = "RootSession"

        internal fun useIpv6(mode: TunMode, requested: Boolean, rules: TproxyRules?): Boolean =
            requested && (mode != TunMode.RootTproxy || rules != null)

        internal fun tunExcludedUids(appUid: Int, mode: AppProxyMode, selected: Set<Int>): List<Int> = when (mode) {
            // 白名单已剔除 root 和自身。再传排除项会让 sing-tun 把两个 UID 之间未选中的应用也纳入接管。
            AppProxyMode.AllowSelected -> emptyList()
            AppProxyMode.AllowAll -> listOf(0, appUid)
            AppProxyMode.DenySelected -> listOf(0, appUid) + selected
        }

        private fun marker(context: Context) = File(context.noBackupFilesDir, "root-session.json")
        fun pending(context: Context) = marker(context).isFile
    }
}
