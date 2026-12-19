package top.yukonga.mishka.service

import android.util.Log
import top.yukonga.mishka.service.RootTetherHijacker.verifyClean
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.NetworkInterface

/**
 * ROOT 模式下的热点流量处置。
 *
 * sing-tun `auto_route=true` 加的 catch-all 规则 (`NOT iif lo → lookup 2022`) 不区分
 * 本机 vs 转发流量，热点客户端包也命中该规则被导进 TUN 表，但 mihomo 对非本机源 IP
 * 的处理不稳（性能差 / 黑洞）。本类通过 `ip rule` / `iptables` 在 sing-tun 规则之前
 * 插队，分两种模式处理热点接口的流量：
 *
 * - BYPASS：在 ip rule priority 8000-8003 插 `goto 9010`（sing-tun 自己加的 nop marker），
 *   越过 catch-all 后命中 Android 原生的 iif-based forward 规则
 *   （`iif <tether> lookup <upstream>`，priority ~21000），让热点流量走手机当前
 *   default interface（wlan0/rmnet 等），完全不碰 mihomo。
 * - PROXY：优先使用 mangle PREROUTING 的 `-j TPROXY` 内核态透明代理，把热点 TCP+UDP
 *   导到 mihomo 的 tproxy-port（`IP_TRANSPARENT` socket），绕开 sing-tun userspace
 *   TCP stack，延迟/吞吐接近 BYPASS。xt_TPROXY 内核模块不可用时退回到"去程+回程都
 *   `lookup 2022`"的 ip rule 对称路径（仍走 userspace stack，性能次于 TPROXY；**去程与
 *   回程必须对称**，一头进 TUN 另一头 goto 出去会让连接建不起来）。
 *
 * 注意 **不能** 用 `lookup main`：Android 的 main 表没有 default route（default 分散在
 * 各 upstream 独立表 wlan0/rmnet_data0 里），命中 main 会立即丢包 → 完全无网。
 *
 * 生命周期：startProxy 成功 → `apply`；stop/死亡路径 → `teardown`。
 * 幂等：重复 apply 同 priority / 同名 chain 会 stderr 报错但内核规则仍单份；teardown
 * 不依赖内存状态，按 priority / chain 名批量删。
 */
internal object RootTetherHijacker {

    private const val TAG = "RootTetherHijacker"

    // ========== BYPASS + fallback ip rule 路径 ==========
    // 低于 sing-tun 默认 rule index 9000，保证先匹配（数字越小优先级越高）
    private const val PRIORITY_V4 = 8000          // 去程：iif <tether>
    private const val PRIORITY_V6 = 8001
    private const val PRIORITY_RETURN_V4 = 8002   // 回程：to <hotspot_subnet>
    private const val PRIORITY_RETURN_V6 = 8003
    private const val TUN_TABLE = RuntimeOverrideBuilder.ROOT_TUN_TABLE

    // sing-tun 内部 nop marker（ruleStart + 10），goto 它会越过 sing-tun 的 9002 catch-all
    // 然后继续匹配后面的 Android 原生规则（iif-based forward rule at ~21000）
    private const val BYPASS_GOTO_TARGET = RuntimeOverrideBuilder.ROOT_TUN_RULE_INDEX + 10

    // ========== TPROXY 路径 ==========
    // mihomo tproxy listener 固定端口，与 mixed-port / redir-port 错开；
    // 仅内核支持并启用热点代理时，ROOT TUN 才需要额外监听此端口
    internal const val TPROXY_PORT = 7895

    // bit 24，避开 Android Netd 低 16 位 mark（permissions / explicit-socket / netId 等）。
    private const val TPROXY_MARK = 0x01000000
    private const val TPROXY_MASK = 0x01000000

    // fwmark 专用 route table；与 sing-tun 的 2022 / 9000 完全错开，
    // Android 内置 ip rule priority 从 10000+ 起，7999 安全
    private const val FWMARK_TABLE = 2024
    private const val PRIORITY_FWMARK = 7999

    // 自定义 mangle chain 名
    private const val CHAIN_NAME = "mishka_tether"

    // DIVERT 子 chain：已建立连接（socket 已 attach 到 mihomo listener）的后续包走这里
    // 仅打 fwmark + ACCEPT，跳过后面的 TPROXY 目标，避免每包重复 socket lookup
    private const val CHAIN_DIVERT_NAME = "mishka_tether_divert"

    // xt_comment 前缀：所有 iptables 规则都打此标签，teardown 精度与第三方模块共存
    // 隔离靠它兜底（grep "mishka:tether:" 即可判定是否为 Mishka 所加）
    internal const val COMMENT_TAG_PREFIX = "mishka:tether:"

    const val DEFAULT_IFACES = "wlan1,wlan2"

    // `-w <秒>`：让 iptables 自己排队等 xtables.lock；重试覆盖等待超时后锁仍被占的极端情况
    internal const val IPT_WAIT_SECONDS = 5

    /** 同一 priority 可能挂多条 rule，删到失败为止；上限纯防呆 */
    private const val MAX_RULES_PER_PRIORITY = 32

    /** 单次 su 跑多条命令时的分段标记 */
    private const val SECTION_MARK = "--- "
    private const val IPT_LOCK_RETRIES = 3
    private const val IPT_LOCK_RETRY_DELAY_MS = 300L

    // 秒数并进令牌，脚本里不再单独写 -w：裸 -w 是无限等待，撞锁会让启动链永久挂起
    private val IPT4 = "iptables -w $IPT_WAIT_SECONDS"
    private val IPT6 = "ip6tables -w $IPT_WAIT_SECONDS"
    private val IPT_BINS = listOf(IPT4, IPT6)

    // iptables 抢锁失败的退出码（resource problem）
    private const val IPT_RESOURCE_PROBLEM_CODE = 4

    enum class Mode(val storageValue: String) {
        BYPASS("bypass"),
        PROXY("proxy");

        companion object {
            fun from(value: String): Mode = entries.firstOrNull { it.storageValue == value } ?: BYPASS
        }
    }

    // xtables.lock 争用不代表模块缺失。重试耗尽后，必需的 IPv4 仍交给安装验证，
    // 可选的 IPv6 则等下次启动再探测，避免拖累整个会话。
    fun probeTproxyRules(ipv6: Boolean, performanceMode: Boolean): TproxyRules? {
        val cmd = buildProbeScript(ipv6, performanceMode)
        repeat(IPT_LOCK_RETRIES) { attempt ->
            val r = runWithOutput(cmd, timeoutSeconds = 30)
            if (r.code == 0) {
                val rules = TproxyRules.entries.firstOrNull { it.name == r.output.lineSequence().last() }
                    ?: TproxyRules.Standard
                Log.i(TAG, "TPROXY probe: ipv6=$ipv6 rules=$rules")
                return rules
            }
            if (!r.isXtablesLockFailure()) {
                Log.w(TAG, "TPROXY unavailable: ipv6=$ipv6 code=${r.code} out=${r.output.oneLine()}")
                return null
            }
            Log.w(TAG, "TPROXY probe: xtables lock busy (attempt ${attempt + 1}/$IPT_LOCK_RETRIES)")
            Thread.sleep(IPT_LOCK_RETRY_DELAY_MS)
        }
        return if (ipv6) null else TproxyRules.Standard
    }

    internal fun buildProbeScript(ipv6: Boolean, performanceMode: Boolean): String = buildString {
        val xt = if (ipv6) IPT6 else IPT4
        val host = if (ipv6) "::1" else "127.0.0.1"
        val chain = "mishka_probe_\$\$"
        val rule = "$xt -t mangle -A $chain"
        // 临时链不挂 hook。只有创建成功才注册清理，避免误删已有链。
        if (ipv6) {
            appendLine("ip -6 addr show dev lo | grep -q 'inet6 ::1/' || exit 1")
            appendLine("ip -6 rule show >/dev/null || exit 1")
        }
        appendLine("$xt -t mangle -N $chain || exit \$?")
        appendLine("trap '$xt -t mangle -F $chain && $xt -t mangle -X $chain' 0")
        appendLine("trap 'exit 1' HUP INT TERM")
        for (proto in listOf("tcp", "udp")) {
            appendLine("$rule -p $proto -m socket -j TPROXY --on-ip $host --on-port 1 --tproxy-mark $TPROXY_MARK/$TPROXY_MASK || exit \$?")
        }
        if (ipv6) {
            appendLine("$rule -m owner --uid-owner 0 -j MARK --set-xmark $TPROXY_MARK/$TPROXY_MASK || exit \$?")
        }
        if (performanceMode) {
            appendLine("if $rule -m conntrack --ctdir REPLY -j RETURN; then")
            appendLine("    if $rule -p tcp -m socket --transparent -j RETURN &&")
            appendLine("       $rule -m conntrack --ctstate NEW,RELATED -j CONNMARK --set-xmark $TPROXY_MARK/$TPROXY_MASK &&")
            appendLine("       $rule -m connmark --mark $TPROXY_MARK/$TPROXY_MASK -j RETURN; then")
            appendLine("        echo ${TproxyRules.Performance}")
            appendLine("    else")
            appendLine("        echo ${TproxyRules.ReplyBypass}")
            appendLine("    fi")
            appendLine("else")
            appendLine("    echo ${TproxyRules.Standard}")
            appendLine("fi")
        } else {
            appendLine("echo ${TproxyRules.Standard}")
        }
    }

    /**
     * 对 interfaces 中每个接口安装对应模式的路由 / iptables 规则。
     * 接口不存在或规则已存在时 stderr 报错，捕获到日志便于排查（EEXIST 是预期）。
     *
     * @param tproxySupported 由 caller（RootSession）提前 probe 得出的结果。
     *        仅 PROXY 模式参考；BYPASS 分支不读。
     */
    fun apply(mode: Mode, interfaces: List<String>, tproxySupported: Boolean, ipv6: Boolean) {
        if (interfaces.isEmpty()) {
            Log.i(TAG, "apply: no interfaces configured, skip (mode=$mode)")
            return
        }
        Log.i(TAG, "Applying tether rules: mode=$mode tproxySupported=$tproxySupported ifaces=$interfaces")
        when (mode) {
            Mode.BYPASS -> applyBypass(interfaces, ipv6)
            Mode.PROXY -> if (tproxySupported) applyTproxy(interfaces, ipv6) else applyProxyFallback(interfaces, ipv6)
        }
    }

    /**
     * BYPASS：ip rule goto sing-tun nop marker → 走 Android 原生 iif-based forward rule。
     * 去程 + 回程均 `goto 9010`，对称、无副作用。
     */
    private fun applyBypass(interfaces: List<String>, ipv6: Boolean) =
        applyIpRuleAction(interfaces, ipv6, action = "goto $BYPASS_GOTO_TARGET", label = "bypass")

    /**
     * PROXY + TPROXY：mangle PREROUTING -i <tether> -j CHAIN，CHAIN 分两路处置：
     *
     * - **已建立连接的快速通道**：`-m socket` 命中已 attach mihomo listener 的包
     *   跳转到 DIVERT 子 chain（仅打 fwmark + ACCEPT）。fwmark 再经本 chain 末段的
     *   fwmark ip rule 命中 `table FWMARK_TABLE`，`local default dev lo` 把包判定
     *   为本机投递，内核直接把包送到已有 socket，不再做 TPROXY 目标的完整 socket
     *   lookup。长连吞吐 / 延迟抖动显著改善（对齐 RootTproxyApplier 本机路径思路）。
     * - **新连接**：对 TCP+UDP 走 `-j TPROXY` 到 mihomo tproxy-port（IP_TRANSPARENT
     *   socket），首个包建立 socket 后续包即走上面的 DIVERT 快速通道。
     *
     * `ip route add local default dev lo table <X>` 是 TPROXY 套路的命门 —— 没有这条
     * 带 fwmark 的包找不到接收 socket，直接被丢。
     */
    private fun applyTproxy(interfaces: List<String>, ipv6: Boolean) {
        // 幂等：清理残留（上次异常退出 / 第三方模块留下的同名 chain）
        runTeardownPass()

        // 整体 apply 走 heredoc 单次 su 调用：CIDR RETURN 规则 ~60 条，per-cmd 模式
        // 每条 ~50-100ms 会让 apply 慢 3-6s；heredoc 单次 fork 全部完成。
        val script = buildApplyTproxyScript(interfaces, ipv6)
        val code = RootHelper.runRootScriptHeredoc(script, timeoutSeconds = 15)
        check(code == 0) { "Tether TPROXY installation failed (code=$code)" }
    }

    internal fun buildApplyTproxyScript(interfaces: List<String>, ipv6: Boolean): String {
        val sb = StringBuilder()
        sb.appendLine("#!/system/bin/sh")
        sb.appendLine("set -e")
        val tables = if (ipv6) IPT_BINS else listOf(IPT4)

        // 1. 专用 mangle chain（主链 + DIVERT 子链）
        sb.appendLine("# === 1. create chains ===")
        for (bin in tables) {
            sb.appendLine("$bin -t mangle -N $CHAIN_NAME 2>/dev/null")
            sb.appendLine("$bin -t mangle -N $CHAIN_DIVERT_NAME 2>/dev/null")
        }

        // 2. DIVERT 子链：ESTABLISHED 流快速通道（MARK + ACCEPT 终止本链匹配）
        sb.appendLine("# === 2. DIVERT chain (fast path for ESTABLISHED) ===")
        for (bin in tables) {
            sb.appendLine("$bin -t mangle -A $CHAIN_DIVERT_NAME -j MARK --set-xmark $TPROXY_MARK/$TPROXY_MASK ${tag("divert-mark")}")
            sb.appendLine("$bin -t mangle -A $CHAIN_DIVERT_NAME -j ACCEPT ${tag("divert-accept")}")
        }

        // 3a. 主链头部：丢弃 conntrack INVALID 包（协议栈异常 / 序列号乱跳 / 校验失败），
        //     避免无效包浪费下游 -m socket 查询与 TPROXY 目标匹配
        sb.appendLine("# === 3a. drop INVALID ===")
        for (bin in tables) {
            sb.appendLine("$bin -t mangle -A $CHAIN_NAME -m conntrack --ctstate INVALID -j DROP ${tag("invalid-drop")} 2>/dev/null")
        }

        // 3. 主链头部：intranet RETURN（除 UDP/53 外）
        //    热点客户端访问局域网（ARP/DHCP/mDNS/AirDrop/SMB/192.168.x.x gateway 等）
        //    直接跳出，不进 DIVERT / TPROXY。明文 DNS 由更早的共享 hook 处理。
        sb.appendLine("# === 3. intranet RETURN (except UDP/53) ===")
        for (net in IptablesIntranet.V4) {
            sb.appendLine("$IPT4 -t mangle -A $CHAIN_NAME -d $net -p udp ! --dport 53 -j RETURN ${tag("intranet-v4")}")
            sb.appendLine("$IPT4 -t mangle -A $CHAIN_NAME -d $net ! -p udp -j RETURN ${tag("intranet-v4")}")
        }
        if (ipv6) for (net in IptablesIntranet.V6) {
            sb.appendLine("$IPT6 -t mangle -A $CHAIN_NAME -d $net -p udp ! --dport 53 -j RETURN ${tag("intranet-v6")} 2>/dev/null")
            sb.appendLine("$IPT6 -t mangle -A $CHAIN_NAME -d $net ! -p udp -j RETURN ${tag("intranet-v6")} 2>/dev/null")
        }

        // 4. 已有 socket → DIVERT（跳过 TPROXY 重拦截）
        sb.appendLine("# === 4. established socket → DIVERT ===")
        for (bin in tables) {
            sb.appendLine("$bin -t mangle -A $CHAIN_NAME -p tcp -m socket -j $CHAIN_DIVERT_NAME ${tag("divert-match-tcp")}")
            sb.appendLine("$bin -t mangle -A $CHAIN_NAME -p udp -m socket -j $CHAIN_DIVERT_NAME ${tag("divert-match-udp")}")
        }

        // 5. 新连接 → TPROXY 到 mihomo tproxy-port
        sb.appendLine("# === 5. new flows → TPROXY ===")
        for (proto in listOf("tcp", "udp")) {
            sb.appendLine(
                "$IPT4 -t mangle -A $CHAIN_NAME -p $proto -j TPROXY " +
                        "--on-ip 127.0.0.1 --on-port $TPROXY_PORT --tproxy-mark $TPROXY_MARK/$TPROXY_MASK ${tag("tproxy-$proto")}"
            )
            if (ipv6) sb.appendLine(
                "$IPT6 -t mangle -A $CHAIN_NAME -p $proto -j TPROXY " +
                        "--on-ip ::1 --on-port $TPROXY_PORT --tproxy-mark $TPROXY_MARK/$TPROXY_MASK ${tag("tproxy-$proto-v6")} 2>/dev/null"
            )
        }

        // 6. 每个热点接口挂 PREROUTING → 跳 CHAIN
        sb.appendLine("# === 6. attach PREROUTING per tether iface ===")
        for (iface in interfaces) {
            val esc = RootHelper.escapeShellSingleQuoted(iface)
            sb.appendLine("$IPT4 -t mangle -A PREROUTING -i $esc -j $CHAIN_NAME ${tag("prejump")}")
            if (ipv6) sb.appendLine("$IPT6 -t mangle -A PREROUTING -i $esc -j $CHAIN_NAME ${tag("prejump-v6")} 2>/dev/null")
        }

        // 7. 策略路由：fwmark → 专用表；表里声明整个地址空间为 local → 内核在 PREROUTING
        //    重新查路由时会把包判定为"本机投递"，从而触发 TPROXY socket 匹配 / DIVERT 命中 socket
        sb.appendLine("# === 7. fwmark policy routing ===")
        sb.appendLine("ip rule add fwmark $TPROXY_MARK/$TPROXY_MASK lookup $FWMARK_TABLE priority $PRIORITY_FWMARK 2>/dev/null")
        if (ipv6) sb.appendLine("ip -6 rule add fwmark $TPROXY_MARK/$TPROXY_MASK lookup $FWMARK_TABLE priority $PRIORITY_FWMARK 2>/dev/null")
        sb.appendLine("ip route add local default dev lo table $FWMARK_TABLE 2>/dev/null")
        if (ipv6) sb.appendLine("ip -6 route add local default dev lo table $FWMARK_TABLE 2>/dev/null")

        sb.appendLine("exit 0")
        return sb.toString()
    }

    /**
     * PROXY 降级路径：xt_TPROXY 不可用时使用。去程 + 回程都 `lookup 2022`，双向对称
     * 进 TUN，由 sing-tun userspace stack 处理。性能次于 TPROXY，但连接可用。
     * 不额外加 MASQUERADE：mihomo TUN 出站本就从本机 IP 发起，无非对称 NAT 风险。
     */
    private fun applyProxyFallback(interfaces: List<String>, ipv6: Boolean) =
        applyIpRuleAction(interfaces, ipv6, action = "lookup $TUN_TABLE", label = "proxy-fallback")

    /**
     * BYPASS 和 PROXY-fallback 共用的 ip rule 装配逻辑。对每个接口插入对称的
     * 去程（iif <tether>）+ 回程（to <subnet>）规则，仅 action 不同：
     * - BYPASS：`goto 9010`
     * - PROXY-fallback：`lookup 2022`
     *
     * 回程 subnet 靠 NetworkInterface 读取；接口未就绪时 WARN 并跳过回程规则，
     * 用户需在热点起来后 restart 代理触发重新 apply。
     */
    private fun applyIpRuleAction(interfaces: List<String>, ipv6: Boolean, action: String, label: String) {
        val script = buildString {
            appendLine("set -e")
            for (iface in interfaces) {
                val escaped = RootHelper.escapeShellSingleQuoted(iface)
                appendLine("ip rule add iif $escaped $action priority $PRIORITY_V4")
                if (ipv6) appendLine("ip -6 rule add iif $escaped $action priority $PRIORITY_V6")
                val v4 = resolveSubnets(iface, v6 = false)
                val v6 = if (ipv6) resolveSubnets(iface, v6 = true) else emptyList()
                for (net in v4) appendLine("ip rule add to $net $action priority $PRIORITY_RETURN_V4")
                for (net in v6) appendLine("ip -6 rule add to $net $action priority $PRIORITY_RETURN_V6")
                if (v4.isEmpty() && v6.isEmpty()) Log.w(TAG, "No return subnet for $iface")
            }
            appendLine("exit 0")
        }
        check(RootHelper.runRootScriptHeredoc(script) == 0) { "Failed to install tether $label rules" }
    }

    /**
     * 读 `NetworkInterface.getByName(iface).interfaceAddresses`，按 prefix 长度算出 CIDR
     * 网络号。接口不存在或无地址时返回空。
     */
    private fun resolveSubnets(iface: String, v6: Boolean): List<String> {
        return try {
            val ni = NetworkInterface.getByName(iface) ?: return emptyList()
            ni.interfaceAddresses.mapNotNull { addr ->
                val inet = addr.address ?: return@mapNotNull null
                if (inet.isLoopbackAddress || inet.isLinkLocalAddress || inet.isAnyLocalAddress) return@mapNotNull null
                val isV4 = inet is Inet4Address
                val isV6 = inet is Inet6Address
                if (v6 && !isV6) return@mapNotNull null
                if (!v6 && !isV4) return@mapNotNull null
                val prefix = addr.networkPrefixLength.toInt()
                if (prefix <= 0) return@mapNotNull null
                cidrNetwork(inet.address, prefix)?.let { "$it/$prefix" }
            }.distinct()
        } catch (e: Exception) {
            Log.w(TAG, "resolveSubnets $iface failed", e)
            emptyList()
        }
    }

    /** 把 raw 地址字节按 prefix 长度掩码，返回点分（v4）或冒号（v6）表示。 */
    private fun cidrNetwork(bytes: ByteArray, prefix: Int): String? {
        if (bytes.size != 4 && bytes.size != 16) return null
        val out = bytes.copyOf()
        for (i in out.indices) {
            val keep = (prefix - i * 8).coerceIn(0, 8)
            val mask = if (keep == 0) 0 else (0xFF shl (8 - keep)) and 0xFF
            out[i] = (out[i].toInt() and mask).toByte()
        }
        return if (out.size == 4) {
            out.joinToString(".") { (it.toInt() and 0xFF).toString() }
        } else {
            // v6：按 16-bit groups
            (0 until 8).joinToString(":") {
                val hi = out[it * 2].toInt() and 0xFF
                val lo = out[it * 2 + 1].toInt() and 0xFF
                ((hi shl 8) or lo).toString(16)
            }
        }
    }

    /**
     * 全路径清理：BYPASS ip rule + fallback ip rule + TPROXY chain & 策略路由。
     * 两类都跑，保证从任意前置状态清理干净（上次异常退出、用户改过 tether mode、
     * xt_TPROXY 时有时无导致上次装的是另一套规则）。
     *
     * [verifyClean] 确认残留时再重试一次，失败要保留会话记录，防止后续启动叠加规则。
     */
    fun teardown(): Boolean {
        Log.i(TAG, "Tearing down tether rules")
        runTeardownPass()
        val report = verifyClean()
        if (report.residual.isEmpty()) {
            Log.i(TAG, "teardown verified clean")
            return true
        }
        Log.w(TAG, "teardown residual after first pass (${report.residual.size}): ${report.residual}, retrying")
        runTeardownPass()
        val retryReport = verifyClean()
        if (retryReport.residual.isEmpty()) {
            Log.i(TAG, "teardown verified clean after retry")
        } else {
            Log.w(
                TAG,
                "teardown residual after retry (${retryReport.residual.size}): ${retryReport.residual} — manual intervention may be needed"
            )
        }
        return retryReport.residual.isEmpty()
    }

    /**
     * 一次 su 跑完整轮清理。逐条 fork 要 ~24 次，Magisk 下每次 30~100ms，
     * 全压在 stop / restart 的关键路径上。
     */
    private fun runTeardownPass() {
        RootHelper.runRootScriptHeredoc(buildTeardownScript())
    }

    // priority 可能与其它模块重叠，删除时同时限定转发动作和表，不能清空整个路由表。
    internal fun buildTeardownScript(): String = buildString {
        appendLine("#!/system/bin/sh")
        for (v6 in listOf(false, true)) {
            val ip = if (v6) "ip -6" else "ip"
            fun remove(priority: Int, action: String) {
                appendLine("i=0; while [ \$i -lt $MAX_RULES_PER_PRIORITY ] && $ip rule del priority $priority $action 2>/dev/null; do i=\$((i+1)); done")
            }
            for (action in listOf("goto $BYPASS_GOTO_TARGET", "lookup $TUN_TABLE")) {
                remove(if (v6) PRIORITY_V6 else PRIORITY_V4, action)
                remove(if (v6) PRIORITY_RETURN_V6 else PRIORITY_RETURN_V4, action)
            }
            remove(PRIORITY_FWMARK, "fwmark $TPROXY_MARK/$TPROXY_MASK lookup $FWMARK_TABLE")
            appendLine("$ip route del local default dev lo table $FWMARK_TABLE 2>/dev/null")
            val bin = if (v6) IPT6 else IPT4
            val label = if (v6) "prejump-v6" else "prejump"
            // -S 可能给 comment 加引号；仅读出接口名并按安装时的参数删除。
            appendLine(
                "$bin -t mangle -S PREROUTING 2>/dev/null | grep -- '-j $CHAIN_NAME' | " +
                        "while read -r op parent flag iface rest; do " +
                        "[ \"\$flag\" = '-i' ] || continue; " +
                        "$bin -t mangle -D PREROUTING -i \"\$iface\" -j $CHAIN_NAME ${tag(label)} 2>/dev/null; done"
            )
            for (chain in listOf(CHAIN_NAME, CHAIN_DIVERT_NAME)) {
                appendLine("$bin -t mangle -F $chain 2>/dev/null")
                appendLine("$bin -t mangle -X $chain 2>/dev/null")
            }
        }
        appendLine("exit 0")
    }

    private data class TeardownReport(val residual: List<String>)

    /** 扫关键锚点：5 个 ip rule priority + 2 个 iptables chain + 专用 route table */
    private fun verifyClean(): TeardownReport {
        val probes = listOf(
            "rule4" to "ip rule show",
            "rule6" to "ip -6 rule show",
            "mangle4" to "$IPT4 -t mangle -S",
            "mangle6" to "$IPT6 -t mangle -S",
            "table4" to "ip route show table $FWMARK_TABLE 2>/dev/null",
            "table6" to "ip -6 route show table $FWMARK_TABLE 2>/dev/null",
        )
        val sections = runSections(probes)

        val residual = mutableListOf<String>()
        for (key in listOf("rule4", "rule6")) {
            val rules = sections[key] ?: return TeardownReport(listOf("cannot read $key"))
            for (line in rules.lineSequence()) {
                if (isTetherRule(line)) residual += "$key $line"
            }
        }
        for ((key, bin) in listOf("mangle4" to "iptables", "mangle6" to "ip6tables")) {
            val mangle = sections[key].orEmpty()
            if (mangle.contains(CHAIN_NAME)) residual += "$bin mangle chain $CHAIN_NAME present"
            if (mangle.contains(CHAIN_DIVERT_NAME)) residual += "$bin mangle chain $CHAIN_DIVERT_NAME present"
        }
        if (sections["table4"]?.contains("local default dev lo") == true) residual += "v4 route table $FWMARK_TABLE non-empty"
        if (sections["table6"]?.contains("local default dev lo") == true) residual += "v6 route table $FWMARK_TABLE non-empty"
        return TeardownReport(residual)
    }

    internal fun isTetherRule(line: String): Boolean = when (line.substringBefore(':').toIntOrNull()) {
        PRIORITY_V4, PRIORITY_V6, PRIORITY_RETURN_V4, PRIORITY_RETURN_V6 ->
            line.contains("goto $BYPASS_GOTO_TARGET") || line.contains("lookup $TUN_TABLE")
        PRIORITY_FWMARK -> line.contains("fwmark 0x1000000/0x1000000") && line.contains("lookup $FWMARK_TABLE")
        else -> false
    }

    /** 一次 su 跑完多条查询，按 `--- <key>` 标记切回各段输出。 */
    private fun runSections(probes: List<Pair<String, String>>): Map<String, String> {
        val script = probes.joinToString("\n") { (key, cmd) -> "echo '$SECTION_MARK$key'; $cmd" }
        val sections = mutableMapOf<String, StringBuilder>()
        var current: StringBuilder? = null
        runWithOutput(script).output.lineSequence().forEach { line ->
            if (line.startsWith(SECTION_MARK)) {
                current = StringBuilder().also { sections[line.removePrefix(SECTION_MARK)] = it }
            } else {
                current?.appendLine(line)
            }
        }
        return sections.mapValues { it.value.toString().trim() }
    }

    fun parseInterfaces(raw: String): List<String> =
        raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }.distinct()

    /**
     * Attach 路径快速自检：本类的任一显著 anchor 是否仍存在。
     * - BYPASS / PROXY-fallback：ip rule priority 8000 存在
     * - PROXY-TPROXY：ip rule priority 7999 存在 或 `mishka_tether` chain 存在
     *
     * app 被杀期间若 iptables 被第三方模块清过（或系统重启），任一 anchor 缺失即视为"规则
     * 已丢"，attach 路径应当 re-apply；全部存在则 skip 重建，避免不必要的 teardown+apply。
     */
    fun anyRulesPresent(): Boolean {
        // TPROXY 路径优先按 xt_comment 扫描（精度最高，可从第三方模块的同 priority 规则中
        // 精确区分出 Mishka 自身的规则）
        val mangle4 = runWithOutput("iptables -t mangle -S").output
        if (mangle4.contains(COMMENT_TAG_PREFIX) || mangle4.contains(CHAIN_NAME)) return true
        val mangle6 = runWithOutput("ip6tables -t mangle -S").output
        if (mangle6.contains(COMMENT_TAG_PREFIX) || mangle6.contains(CHAIN_NAME)) return true
        // BYPASS / PROXY-fallback 不走 iptables，只靠 ip rule；priority 属 Mishka 独占区间
        val v4Rules = runWithOutput("ip rule show").output
        return v4Rules.lineSequence().any(::isTetherRule)
    }

    /**
     * 生成 `-m comment --comment "mishka:tether:<tag>"` 片段；追加到 iptables 命令末尾。
     * sh 双引号解析后 iptables 收到单个 arg `mishka:tether:<tag>`，与 teardown 侧的
     * 逐行 -S → -D 反向构造兼容（`-m comment --comment` 作为规则一部分随同删除）。
     */
    private fun tag(label: String): String = "-m comment --comment \"$COMMENT_TAG_PREFIX$label\""

    private data class ShellResult(val code: Int, val output: String)

    /** 失败是否源于抢不到 xtables.lock。code 4 是锁争用；文本匹配兜底 su 包装掉返回码的 ROM */
    private fun ShellResult.isXtablesLockFailure(): Boolean =
        code == IPT_RESOURCE_PROBLEM_CODE || output.contains("xtables lock", ignoreCase = true)

    /** 只认带数字的 `-w`：裸 `-w` 是无限等待，等同于没带。 */
    private val IPT_WAIT_PRESENT = Regex("""\s-w\s+\d""")

    /** 给 iptables/ip6tables 补 `-w <秒>`。已带秒数或非 iptables 命令原样返回 */
    private fun withIptablesWait(command: String): String {
        if (!command.startsWith("iptables ") && !command.startsWith("ip6tables ")) return command
        if (IPT_WAIT_PRESENT.containsMatchIn(command)) return command
        return command.replaceFirst(Regex("^(ip6?tables)\\s+"), "$1 -w $IPT_WAIT_SECONDS ")
    }

    private fun runWithOutput(command: String, timeoutSeconds: Long = IPT_WAIT_SECONDS + 5L): ShellResult {
        return try {
            val process = ProcessBuilder("su", "-c", withIptablesWait(command))
                .redirectErrorStream(true)   // 合并 stderr，失败原因会进 output
                .start()
            val (code, output) = RootHelper.awaitDrained(process, timeoutSeconds)
            ShellResult(code, output)
        } catch (e: Exception) {
            ShellResult(-1, e.message ?: e.javaClass.simpleName)
        }
    }

    private fun String.oneLine(): String =
        if (isEmpty()) "<ok>" else replace('\n', '|').take(120)
}
