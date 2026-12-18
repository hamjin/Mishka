package top.yukonga.mishka.platform

import android.util.Log
import java.net.Inet4Address
import java.net.NetworkInterface

private val rootInterfacePattern = Regex("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}")
internal fun validRootInterface(value: String) = rootInterfacePattern.matches(value) && value != "lo"

// 主 Wi-Fi 与热点接口名随 ROM 变化，扫描只提供候选，最终由用户勾选。
fun scanTetherInterfaces(): List<String> {
    return try {
        NetworkInterface.getNetworkInterfaces()
            .toList()
            .filter { iface ->
                iface.isUp && !iface.isLoopback && isCandidateName(iface.name) && hasSiteLocalIpv4(iface)
            }
            .map { it.name }
            .distinct()
    } catch (e: Exception) {
        Log.w("TetherScanner", "enumerate interfaces failed", e)
        emptyList()
    }
}

private fun isCandidateName(name: String): Boolean {
    if (name.startsWith("tun")) return false
    if (name.startsWith("utun")) return false
    if (name.startsWith("rmnet")) return false
    if (name.startsWith("dummy")) return false
    if (name.startsWith("p2p")) return false
    if (name.startsWith("ccmni")) return false   // 联发科蜂窝
    return validRootInterface(name)
}

private fun hasSiteLocalIpv4(iface: NetworkInterface): Boolean {
    val addresses = iface.inetAddresses ?: return false
    for (addr in addresses) {
        if (addr !is Inet4Address) continue
        if (addr.isLoopbackAddress) continue
        if (addr.isLinkLocalAddress) continue   // 169.254/16 忽略
        if (addr.isSiteLocalAddress) return true
    }
    return false
}
