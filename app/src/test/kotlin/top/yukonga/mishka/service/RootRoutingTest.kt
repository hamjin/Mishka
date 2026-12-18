package top.yukonga.mishka.service

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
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
        assertContains(script, "trap tproxy_rollback 0")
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
