package top.yukonga.mishka.service

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import top.yukonga.mishka.platform.TunMode
import top.yukonga.mishka.platform.validRootInterface
import top.yukonga.mishka.viewmodel.AppProxyMode

class RootRoutingTest {
    @Test
    fun tunAllowListDoesNotMixIncludeAndExcludeRanges() {
        val selected = setOf(2000, 10134, 10323)
        assertTrue(RootSession.tunExcludedUids(10276, AppProxyMode.AllowSelected, selected).isEmpty())
        assertEquals(listOf(0, 10276), RootSession.tunExcludedUids(10276, AppProxyMode.AllowAll, selected))
        assertEquals(listOf(0, 10276) + selected, RootSession.tunExcludedUids(10276, AppProxyMode.DenySelected, selected))
    }

    @Test
    fun tproxyAllowListExcludesSelfAndDoesNotInstallIPv6ByDefault() {
        val script = RootTproxyApplier.buildApplyScript(
            10001, setOf(10001, 10002), AppProxyMode.AllowSelected, listOf("wlan1"), false,
        )
        assertContains(script, "--uid-owner 10001 -j RETURN")
        assertContains(script, "--uid-owner 0 -j RETURN")
        assertFalse(script.contains("--uid-owner 10001 -j MARK"))
        assertContains(script, "--uid-owner 10002 -j MARK")
        assertContains(script, "--on-ip 127.0.0.1 --on-port 7895")
        assertFalse(script.contains("--on-ip ::1"))
        assertFalse(script.contains("ip -6 rule add"))
        assertFalse(script.contains("CONNMARK"))
        assertFalse(script.contains("--ctdir"))
        assertFalse(script.contains("--transparent"))
        assertContains(script, "trap tproxy_rollback 0")
    }

    @Test
    fun ipv6TproxyRequiresItsOwnKernelSupportButNotPerformanceExtensions() {
        assertFalse(RootSession.useIpv6(TunMode.RootTproxy, requested = true, rules = null))
        assertTrue(RootSession.useIpv6(TunMode.RootTun, requested = true, rules = null))
        for (rules in TproxyRules.entries) {
            assertFalse(RootSession.useIpv6(TunMode.RootTproxy, requested = false, rules))
            assertTrue(RootSession.useIpv6(TunMode.RootTproxy, requested = true, rules))
        }
        val probe = RootTetherHijacker.buildProbeScript(ipv6 = true, performanceMode = false)
        assertContains(probe, "ip -6 addr show dev lo")
        assertContains(probe, "ip6tables -w 5 -t mangle -N")
        for (proto in listOf("tcp", "udp")) {
            assertContains(probe, "-p $proto -m socket -j TPROXY --on-ip ::1")
        }
        assertFalse(probe.contains("CONNMARK"))
        assertFalse(probe.contains("-I PREROUTING"))
        val fastProbe = RootTetherHijacker.buildProbeScript(ipv6 = false, performanceMode = true)
        assertContains(fastProbe, "-m conntrack --ctdir REPLY")
        assertContains(fastProbe, "-m socket --transparent")
        assertContains(fastProbe, "-j CONNMARK --set-xmark")
        assertContains(fastProbe, "-m connmark --mark")
    }

    @Test
    fun performanceRulesClassifyNewFlowsAndProtectDnsAndBypassUids() {
        val script = RootTproxyApplier.buildApplyScript(
            10001, setOf(0, 10001, 10002), AppProxyMode.AllowSelected, listOf("ap0"), true,
            TproxyRules.Performance, TproxyRules.Performance,
        )
        val mark = "${RootTproxyApplier.MARK}/${RootTproxyApplier.MASK}"
        for (xt in listOf("iptables", "ip6tables")) {
            val rules = script.lines().filter { it.startsWith("$xt -w 5 -t mangle -A ") }
            fun chain(name: String) = rules.filter { it.contains("-A mishka_tproxy_$name ") }.joinToString("\n")
            val output = chain("out")
            val newOutput = chain("out_new")
            for (uid in listOf(0, 10001)) {
                assertContains(output, "--uid-owner $uid -j RETURN")
                assertFalse(newOutput.contains("--uid-owner $uid "))
            }
            assertContains(newOutput, "--uid-owner 10002 -j CONNMARK --set-xmark $mark")
            assertFalse(newOutput.contains("out_new -j CONNMARK --set-xmark $mark"))
            assertContains(newOutput, "--dst-type LOCAL -j RETURN")
            assertContains(newOutput, if (xt == "iptables") "192.168.0.0/16" else "fc00::/7")
            assertFalse(output.contains(" -d "))
            assertContains(output, "-p tcp --syn -m conntrack --ctstate NEW,RELATED -j mishka_tproxy_out_new")
            assertContains(output, "-p udp -m conntrack --ctstate NEW,RELATED -j mishka_tproxy_out_new")
            assertContains(output, "-m connmark --mark $mark -j MARK --set-xmark $mark")
            for (parent in listOf(output, chain("pre"))) {
                val reply = parent.indexOf("--ctdir REPLY -j RETURN")
                for (proto in listOf("tcp", "udp")) {
                    assertTrue(parent.indexOf("-p $proto --dport 53 -j RETURN") in 0 until reply)
                }
                assertTrue(reply < parent.indexOf(if (parent == output) "--syn" else "-i lo"))
            }
            assertContains(chain("pre"), "-i lo -m mark --mark $mark -j mishka_tproxy_capture")
            assertContains(chain("pre"), "-i 'ap0' -j mishka_tproxy_tether")
            assertContains(chain("tether"), "-m connmark --mark $mark -j mishka_tproxy_capture")
            assertContains(chain("tether_new"), "-j CONNMARK --set-xmark $mark")
            val capture = chain("capture")
            assertContains(capture, "-p tcp -m socket --transparent -j mishka_tproxy_divert")
            assertContains(capture, "-p udp -j TPROXY")
            assertFalse(capture.contains("-p udp -m socket"))
            for (name in listOf("out_new", "tether", "tether_new", "capture")) {
                assertContains(script, "$xt -w 5 -t mangle -F mishka_tproxy_$name ")
                assertContains(script, "$xt -w 5 -t mangle -X mishka_tproxy_$name ")
            }
        }
    }

    @Test
    fun performanceFallbackIsPerFamilyAndRespectsDenyList() {
        val script = RootTproxyApplier.buildApplyScript(
            10001, setOf(10123), AppProxyMode.DenySelected, emptyList(), true,
            TproxyRules.Performance, TproxyRules.ReplyBypass,
        )
        val v4 = script.lines().filter { it.startsWith("iptables ") }.joinToString("\n")
        val v6 = script.lines().filter { it.startsWith("ip6tables ") }.joinToString("\n")
        assertTrue(v4.indexOf("--uid-owner 10123 -j RETURN") in 0 until v4.indexOf("out_new -j CONNMARK --set-xmark 16777216/"))
        assertFalse(v4.contains("-N mishka_tproxy_tether"))
        assertContains(v6, "--ctdir REPLY -j RETURN")
        assertContains(v6, "--uid-owner 10123 -j RETURN")
        assertContains(v6, "-p udp -i lo -j TPROXY --on-ip ::1")
        assertFalse(v6.contains("CONNMARK"))
        assertFalse(v6.contains("--transparent"))
    }

    @Test
    fun tproxyDenyListIsAppliedBeforeCatchAll() {
        val script = RootTproxyApplier.buildApplyScript(
            10001, setOf(10123), AppProxyMode.DenySelected, emptyList(), true,
        )
        assertContains(script, "--on-ip ::1 --on-port 7895")
        val bypass = script.indexOf("--uid-owner 10123 -j RETURN")
        assertTrue(bypass >= 0 && bypass < script.indexOf("mishka:tproxy:out-mark-tcp"))
    }

    @Test
    fun bypassTetherCanUseGatewayDnsWithoutCapture() {
        val script = RootDnsApplier.buildApplyScript(10001, emptyList(), listOf("ap0"), 25353)
        assertContains(script, "--uid-owner 0 --gid-owner 3005 -j RETURN")
        assertFalse(script.contains("--uid-owner 0 -j RETURN"))
        assertContains(script, "--uid-owner 10001 -j RETURN")
        assertContains(script, "-i 'ap0' -j ACCEPT")
        assertFalse(script.contains("-i 'ap0' -p udp --dport 53 -j MARK"))
        assertContains(script, "--to-destination 127.0.0.1:25353")
        assertContains(script, "--to-destination [::1]:25353")
    }

    @Test
    fun tetherProtocolAndTeardownAreScoped() {
        val script = RootTetherHijacker.buildApplyTproxyScript(listOf("wlan1"), false)
        assertFalse(script.contains("ip6tables"))
        assertFalse(script.contains("ip -6"))
        assertContains(script, "iptables -w 5")
        assertContains(script, "-i 'wlan1' -j mishka_tether")
        val cleanup = RootTetherHijacker.buildTeardownScript()
        assertFalse(cleanup.contains("route flush"))
        assertContains(cleanup, "rule del priority 8000 goto 9010")
        assertTrue(RootTetherHijacker.isTetherRule("8000: from all iif wlan1 goto 9010"))
        assertFalse(RootTetherHijacker.isTetherRule("8000: from all lookup main"))
        assertFalse(RootTetherHijacker.isTetherRule("7999: from all lookup 2024"))
    }

    @Test
    fun onlyInterfaceNamesAreAccepted() {
        for (name in listOf("wlan1", "ap0", "rndis0", "bt-pan", "swlan0.10")) assertTrue(validRootInterface(name))
        for (name in listOf("", "lo", "wlan+", "a/b", "a\nb", "abcdefghijklmnop", "-i", "wlan0;")) {
            assertFalse(validRootInterface(name))
        }
        assertEquals("'a'\\''b'", RootHelper.escapeShellSingleQuoted("a'b"))
    }
}
