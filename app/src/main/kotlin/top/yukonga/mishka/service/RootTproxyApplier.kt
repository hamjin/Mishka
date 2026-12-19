package top.yukonga.mishka.service

import android.util.Log
import top.yukonga.mishka.viewmodel.AppProxyMode

internal enum class TproxyRules { Standard, ReplyBypass, Performance }

/**
 * ROOT TPROXY 模式的 netfilter 规则装配。
 *
 * 与 [RootTetherHijacker] 互斥（前者为仅热点 TPROXY，本类扩展到本机 + 热点全流量）：
 * - 本类只接管 `mangle PREROUTING + OUTPUT`；共享 DNS 由 [RootDnsApplier] 接管；
 * - mihomo 此模式下 `tun.enable=false`、`tproxy-port=7895`，不设置 SO_MARK；
 * - sing-tun 完全不初始化，流量全部靠 iptables fwmark + `ip route add local default dev lo` 透明劫持。
 *
 * 与 [RootTetherHijacker] 共享 fwmark、路由表和优先级，避开 Android Netd 的低 16 位标记。
 *
 * 生命周期：`RootSession.activate`（ROOT_TPROXY 分支）成功后 apply；
 * stop/restart/进程死亡三路径 teardown（都走 NonCancellable）。
 * 幂等：重复 apply 先清残留，任一必要命令失败在同一 su batch 回滚并抛异常。
 */
internal object RootTproxyApplier {

    private const val TAG = "RootTproxyApplier"

    // ========== fwmark / route table / priority（与 RootTetherHijacker 共享） ==========
    internal const val MARK = 0x01000000
    internal const val MASK = 0x01000000
    internal const val TABLE = 2024
    internal const val PRIORITY = 7999

    // ========== mihomo 监听端口 ==========
    internal const val TPROXY_PORT = RootTetherHijacker.TPROXY_PORT  // 7895

    // ========== mihomo 出站自绕方式 ==========
    // **不用** mihomo 的 `routing-mark` + `-m mark -j RETURN` 做精确放行：Android Netd
    // 用 fwmark 低 16 位编码 netId（见 `ip rule` 里的 `fwmark 0x1006d/0x1ffff lookup wlan0`），
    // mihomo 带任何 SO_MARK 都会被当成不存在的 netId，命中 legacy_system 表（无默认路由）
    // → mihomo 出站全部 network unreachable。
    // 现方案：不设 SO_MARK，按 `-m owner --uid-owner 0 -j RETURN` 放行所有 root 进程。
    // mihomo 通过 su 以 uid=0 运行，因此精确覆盖；副作用是 adbd/系统 root 工具的出站也不经 TPROXY，
    // 但用户空间 app（uid 10000+）全部正常代理。
    internal const val MIHOMO_BYPASS_UID = 0

    // ========== 自建 chain 名 ==========
    private const val CHAIN_PRE = "mishka_tproxy_pre"
    private const val CHAIN_OUT = "mishka_tproxy_out"
    private const val CHAIN_DIVERT = "mishka_tproxy_divert"
    private const val CHAIN_OUT_NEW = "mishka_tproxy_out_new"
    private const val CHAIN_TETHER = "mishka_tproxy_tether"
    private const val CHAIN_TETHER_NEW = "mishka_tproxy_tether_new"
    private const val CHAIN_CAPTURE = "mishka_tproxy_capture"
    private val chains = listOf(CHAIN_PRE, CHAIN_OUT, CHAIN_DIVERT, CHAIN_OUT_NEW, CHAIN_TETHER, CHAIN_TETHER_NEW, CHAIN_CAPTURE)

    // 仅用于迁移清理旧版本 NAT DNS，不再安装这些链。
    private const val LEGACY_DNS_PRE = "mishka_dns_pre"
    private const val LEGACY_DNS_OUT = "mishka_dns_out"

    // 标签只标识自有规则，不能误删第三方代理模块的 hook。
    internal const val COMMENT_TAG_PREFIX = "mishka:tproxy:"

    /** 生成 `-m comment --comment "mishka:tproxy:<label>"` 片段；追加到 iptables 命令末尾。 */
    private fun tag(label: String): String = "-m comment --comment \"$COMMENT_TAG_PREFIX$label\""

    /**
     * 装配全部 TPROXY 规则。
     *
     * @param appUid Mishka 自身 UID（兜底自绕，routing-mark 之外的防御深度）
     * @param selectedUids AppProxyMode 的已选 UID 集合（白/黑名单语义由 mode 决定）
     * @param mode 分应用代理模式
     * @param tetherIfaces 热点接口列表（复用 ROOT_TETHER_IFACES 存储项）
     * @param ipv6Enabled 是否注入 ip6tables / `ip -6` 规则。复用 [StorageKeys.VPN_ALLOW_IPV6]：
     *   关闭（默认）时 IPv6 出站走内核原生主路由表，不被劫持到 mihomo；与 VPN/ROOT TUN
     *   `inet6-address` 控制粒度对齐，避免 mihomo `ipv6: false` 时 TPROXY 重定向 → 拨号
     *   失败 → App 重试紧密循环造成 mihomo 内存增长。
     */
    fun apply(
        appUid: Int,
        selectedUids: Set<Int>,
        mode: AppProxyMode,
        tetherIfaces: List<String>,
        ipv6Enabled: Boolean,
        ipv4Rules: TproxyRules,
        ipv6Rules: TproxyRules,
    ) {
        Log.i(TAG, "apply: appUid=$appUid mode=$mode selected=${selectedUids.size} ifaces=$tetherIfaces " +
                "v4=$ipv4Rules v6=${ipv6Rules.takeIf { ipv6Enabled }}")
        val script = buildApplyScript(appUid, selectedUids, mode, tetherIfaces, ipv6Enabled, ipv4Rules, ipv6Rules)
        val code = RootHelper.runRootScriptHeredoc(script, timeoutSeconds = 120)
        check(code == 0) { "ROOT TPROXY installation failed (code=$code); rollback attempted" }
        Log.i(TAG, "apply finished")
    }

    /**
     * 拆除全部 TPROXY 规则（严格逆序 + 每步 `|| true`，幂等）。
     */
    fun teardown(): Boolean {
        Log.i(TAG, "teardown")
        val code = RootHelper.runRootScriptHeredoc(buildTeardownScript(), timeoutSeconds = 120)
        Log.i(TAG, "teardown finished code=$code")
        return code == 0
    }


    // ========================================================================
    // 脚本生成
    // ========================================================================

    internal fun buildApplyScript(
        appUid: Int,
        selectedUids: Set<Int>,
        mode: AppProxyMode,
        tetherIfaces: List<String>,
        ipv6Enabled: Boolean,
        ipv4Rules: TproxyRules = TproxyRules.Standard,
        ipv6Rules: TproxyRules = TproxyRules.Standard,
    ): String {
        // 清理覆盖两个地址族，只有新装规则受本次 IPv6 开关和探测结果约束。
        val tables = if (ipv6Enabled) TABLES else V4_ONLY_TABLES
        val sb = StringBuilder()
        sb.appendLine("#!/system/bin/sh")
        sb.appendLine("tproxy_cleanup() {")
        sb.append(buildTeardownScript(includeShebang = false))
        sb.appendLine("}")
        sb.appendLine(
            """
            tproxy_rollback() {
                tproxy_status=${'$'}?
                trap - 0 HUP INT TERM
                if [ "${'$'}tproxy_status" -ne 0 ]; then
                    set +e
                    echo 'ROOT TPROXY install failed; rolling back' >&2
                    tproxy_cleanup
                fi
                exit "${'$'}tproxy_status"
            }
            trap tproxy_rollback 0
            trap 'exit 1' HUP INT TERM
            set -e
            tproxy_cleanup || true
            """.trimIndent()
        )
        sb.appendLine()
        sb.appendLine("ip rule add fwmark $MARK/$MASK lookup $TABLE priority $PRIORITY")
        sb.appendLine("ip route add local default dev lo table $TABLE")
        if (ipv6Enabled) {
            sb.appendLine("ip -6 rule add fwmark $MARK/$MASK lookup $TABLE priority $PRIORITY")
            sb.appendLine("ip -6 route add local default dev lo table $TABLE")
        }

        sb.appendLine()
        for (t in tables) {
            val rules = if (t == IPT4) ipv4Rules else ipv6Rules
            Family(sb, t, rules).install(appUid, selectedUids, mode, tetherIfaces)
        }
        // 顶层 jump 不打 comment：teardown 的 `-D PREROUTING -j <chain>` 必须与 apply 时的
        // 规则逐参数精确匹配，一旦带上 comment，`-D` 也得原样带同一条 comment 才删得掉
        for (t in tables) {
            sb.appendLine("$t -t mangle -I PREROUTING -j $CHAIN_PRE")
            sb.appendLine("$t -t mangle -I OUTPUT -j $CHAIN_OUT")
        }

        sb.appendLine()
        sb.appendLine("exit 0")
        return sb.toString()
    }

    private fun buildTeardownScript(includeShebang: Boolean = true): String {
        val sb = StringBuilder()
        if (includeShebang) {
            sb.appendLine("#!/system/bin/sh")
            sb.appendLine("set +e")
        }
        sb.appendLine("# === 删除精确匹配的自有 hook，兼容重复安装的残留 ===")
        fun removeRule(t: String, table: String, parent: String, args: String) {
            sb.appendLine("tproxy_i=0; while [ \$tproxy_i -lt 32 ] && $t -t $table -C $parent $args 2>/dev/null; do")
            sb.appendLine("$t -t $table -D $parent $args 2>/dev/null || break")
            sb.appendLine("tproxy_i=\$((tproxy_i+1)); done")
        }
        for (t in TABLES) {
            // 仅清除直接挂在 PREROUTING 的自有 DIVERT hook。
            removeRule(t, "mangle", "PREROUTING", "-p tcp -m socket -j $CHAIN_DIVERT")
            removeRule(t, "mangle", "PREROUTING", "-j $CHAIN_PRE")
            removeRule(t, "mangle", "OUTPUT", "-j $CHAIN_OUT")
            removeRule(t, "nat", "PREROUTING", "-j $LEGACY_DNS_PRE")
            removeRule(t, "nat", "OUTPUT", "-j $LEGACY_DNS_OUT")
            // 重启时模式可能已切换，先断开两套规则的全部引用再删链。
            for (c in chains) {
                sb.appendLine("$t -t mangle -F $c 2>/dev/null || true")
            }
            for (c in chains) {
                sb.appendLine("$t -t mangle -X $c 2>/dev/null || true")
            }
            for (c in listOf(LEGACY_DNS_PRE, LEGACY_DNS_OUT)) {
                sb.appendLine("$t -t nat -F $c 2>/dev/null || true")
                sb.appendLine("$t -t nat -X $c 2>/dev/null || true")
            }
        }
        sb.appendLine()
        sb.appendLine("# === ip rule + route ===")
        sb.appendLine("tproxy_i=0; while [ \$tproxy_i -lt 32 ] && ip rule del fwmark $MARK/$MASK lookup $TABLE priority $PRIORITY 2>/dev/null; do tproxy_i=\$((tproxy_i+1)); done")
        sb.appendLine("tproxy_i=0; while [ \$tproxy_i -lt 32 ] && ip -6 rule del fwmark $MARK/$MASK lookup $TABLE priority $PRIORITY 2>/dev/null; do tproxy_i=\$((tproxy_i+1)); done")
        sb.appendLine("ip route del local default dev lo table $TABLE 2>/dev/null || true")
        sb.appendLine("ip -6 route del local default dev lo table $TABLE 2>/dev/null || true")
        if (includeShebang) {
            for (t in TABLES) {
                sb.appendLine("if $t -t mangle -S 2>/dev/null | grep -Eq '${chains.joinToString("|")}'; then exit 1; fi")
            }
            for (ip in listOf("ip", "ip -6")) {
                sb.appendLine("if $ip rule show | grep -Eq '^$PRIORITY:.*fwmark 0x1000000/0x1000000.*lookup $TABLE( |\$)'; then exit 1; fi")
                sb.appendLine("if $ip route show table $TABLE 2>/dev/null | grep -q 'local default dev lo'; then exit 1; fi")
            }
            sb.appendLine("exit 0")
        }
        return sb.toString()
    }

    private class Family(private val sb: StringBuilder, xt: String, private val rules: TproxyRules) {
        private val cmd = "$xt -t mangle"
        private val ipv6 = xt == IPT6
        private val fast = rules == TproxyRules.Performance
        private val host = if (ipv6) "::1" else "127.0.0.1"
        private val protocols = listOf("tcp", "udp")

        private fun rule(chain: String, args: String, label: String, optional: Boolean = false) {
            val suffix = if (optional) " 2>/dev/null || true" else ""
            sb.appendLine("$cmd -A $chain $args ${tag(label)}$suffix")
        }

        fun install(appUid: Int, selectedUids: Set<Int>, mode: AppProxyMode, tetherIfaces: List<String>) {
            for (chain in listOf(CHAIN_PRE, CHAIN_OUT, CHAIN_DIVERT)) sb.appendLine("$cmd -N $chain")
            rule(CHAIN_DIVERT, "-j MARK --set-xmark $MARK/$MASK", "divert-mark")
            rule(CHAIN_DIVERT, "-j ACCEPT", "divert-accept")

            // attach 时数据 hook 可能暂时排在共享 DNS hook 前面。
            rule(CHAIN_PRE, "-m mark --mark ${RootDnsApplier.MARK}/${RootDnsApplier.MASK} -j ACCEPT", "pre-dns-accept")
            rule(CHAIN_OUT, "-m owner --uid-owner $MIHOMO_BYPASS_UID -j RETURN", "out-bypass-root")
            if (appUid != MIHOMO_BYPASS_UID) {
                rule(CHAIN_OUT, "-m owner --uid-owner $appUid -j RETURN", "out-bypass-self")
            }
            for (proto in protocols) {
                rule(CHAIN_OUT, "-p $proto --dport ${RootDnsApplier.DNS_PORT} -j RETURN", "out-dns-$proto")
                if (fast) rule(CHAIN_PRE, "-p $proto --dport ${RootDnsApplier.DNS_PORT} -j RETURN", "pre-dns-$proto")
            }
            // connmark 由双向共享，回复包不能按原方向的代理决定再投递一次。
            if (rules != TproxyRules.Standard) {
                rule(CHAIN_PRE, "-m conntrack --ctdir REPLY -j RETURN", "pre-reply")
                rule(CHAIN_OUT, "-m conntrack --ctdir REPLY -j RETURN", "out-reply")
            }

            if (fast) {
                newFlows(CHAIN_OUT, CHAIN_OUT_NEW)
                appRules(CHAIN_OUT_NEW, appUid, selectedUids, mode)
                for (proto in protocols) {
                    rule(CHAIN_OUT, "-p $proto -m connmark --mark $MARK/$MASK -j MARK --set-xmark $MARK/$MASK", "out-mark-$proto")
                }
                performanceIngress(tetherIfaces)
            } else {
                bypassDestinations(CHAIN_OUT, localOutput = true)
                appRules(CHAIN_OUT, appUid, selectedUids, mode)
                bypassDestinations(CHAIN_PRE, localOutput = false)
                for (proto in protocols) {
                    rule(CHAIN_PRE, "-p $proto -m socket -j $CHAIN_DIVERT", "pre-divert-$proto")
                }
                capture(CHAIN_PRE, "-i lo ", "pre-tproxy-lo")
                for (iface in tetherIfaces) {
                    capture(CHAIN_PRE, "-i ${RootHelper.escapeShellSingleQuoted(iface)} ", "pre-tproxy-tether")
                }
            }
        }

        private fun performanceIngress(tetherIfaces: List<String>) {
            sb.appendLine("$cmd -N $CHAIN_CAPTURE")
            // 回环重入沿用 OUTPUT 的包标记，不能把本机放行的连接当成热点新连接。
            rule(CHAIN_PRE, "-i lo -m mark --mark $MARK/$MASK -j $CHAIN_CAPTURE", "pre-loopback")
            if (tetherIfaces.isNotEmpty()) {
                sb.appendLine("$cmd -N $CHAIN_TETHER")
                for (iface in tetherIfaces) {
                    rule(CHAIN_PRE, "-i ${RootHelper.escapeShellSingleQuoted(iface)} -j $CHAIN_TETHER", "pre-tether")
                }
                newFlows(CHAIN_TETHER, CHAIN_TETHER_NEW)
                rule(CHAIN_TETHER_NEW, "-j CONNMARK --set-xmark $MARK/$MASK", "tether-mark")
                rule(CHAIN_TETHER, "-m connmark --mark $MARK/$MASK -j $CHAIN_CAPTURE", "tether-capture")
            }
            rule(CHAIN_CAPTURE, "-p tcp -m socket --transparent -j $CHAIN_DIVERT", "pre-divert-tcp")
            capture(CHAIN_CAPTURE, "", "pre-tproxy")
        }

        private fun newFlows(parent: String, chain: String) {
            sb.appendLine("$cmd -N $chain")
            rule(parent, "-p tcp --syn -m conntrack --ctstate NEW,RELATED -j $chain", "new-tcp")
            rule(parent, "-p udp -m conntrack --ctstate NEW,RELATED -j $chain", "new-udp")
            // 重传和未收到回复的 UDP 仍可处于 NEW，重新判断前只清除自有位。
            rule(chain, "-j CONNMARK --set-xmark 0/$MASK", "reset-decision")
            bypassDestinations(chain, localOutput = parent == CHAIN_OUT)
        }

        private fun bypassDestinations(chain: String, localOutput: Boolean) {
            val label = if (localOutput) "out" else "pre"
            rule(chain, "-m addrtype --dst-type LOCAL -j RETURN", "$label-local", optional = true)
            if (localOutput && !ipv6) {
                rule(chain, "-m addrtype --dst-type BROADCAST -j RETURN", "out-broadcast", optional = true)
            }
            // CIDR 匹配失败必须触发回滚，不能把内网地址交给透明代理。
            for (net in if (ipv6) IptablesIntranet.V6 else IptablesIntranet.V4) {
                if (fast || localOutput) {
                    rule(chain, "-d $net -j RETURN", "$label-intranet")
                } else {
                    rule(chain, "-d $net -p udp ! --dport 53 -j RETURN", "$label-intranet")
                    rule(chain, "-d $net ! -p udp -j RETURN", "$label-intranet")
                }
            }
        }

        private fun appRules(chain: String, appUid: Int, selectedUids: Set<Int>, mode: AppProxyMode) {
            fun mark(owner: String, label: String) {
                if (fast) {
                    rule(chain, "${owner}-j CONNMARK --set-xmark $MARK/$MASK", label)
                } else {
                    for (proto in protocols) {
                        rule(chain, "-p $proto ${owner}-j MARK --set-xmark $MARK/$MASK", "$label-$proto")
                    }
                }
            }
            if (mode == AppProxyMode.AllowSelected) {
                for (uid in selectedUids) {
                    if (uid != appUid && uid != MIHOMO_BYPASS_UID) mark("-m owner --uid-owner $uid ", "out-mark-uid")
                }
                return
            }
            if (mode == AppProxyMode.DenySelected) {
                for (uid in selectedUids) rule(chain, "-m owner --uid-owner $uid -j RETURN", "out-deny-uid")
            }
            mark("", "out-mark")
        }

        private fun capture(chain: String, input: String, label: String) {
            for (proto in protocols) {
                rule(chain, "-p $proto ${input}-j TPROXY --on-ip $host --on-port $TPROXY_PORT --tproxy-mark $MARK/$MASK", "$label-$proto")
            }
        }
    }

    // 秒数并进令牌，脚本里不再单独写 -w（理由见 RootTetherHijacker.IPT4）
    private val IPT4 = "iptables -w ${RootTetherHijacker.IPT_WAIT_SECONDS}"
    private val IPT6 = "ip6tables -w ${RootTetherHijacker.IPT_WAIT_SECONDS}"

    private val TABLES = listOf(IPT4, IPT6)
    private val V4_ONLY_TABLES = listOf(IPT4)
}
