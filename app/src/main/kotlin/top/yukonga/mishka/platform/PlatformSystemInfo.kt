package top.yukonga.mishka.platform

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Debug
import android.os.Process
import android.os.SystemClock
import top.yukonga.mishka.service.RuntimeOverrideBuilder
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

enum class NetworkAddressType { Unknown, Tun, Lan, Wan }

data class NetworkInfoData(
    val localIp: String = "--",
    val interfaceName: String = "--",
    val addressType: NetworkAddressType = NetworkAddressType.Unknown,
)

class PlatformSystemInfo(context: Context) {
    private val connectivityManager = context.getSystemService(ConnectivityManager::class.java)
    private var previousCpuTime = 0L
    private var previousElapsed = -1L

    fun getNetworkInfo(tunMode: TunMode, tunDevice: String): NetworkInfoData {
        return try {
            when (tunMode) {
                TunMode.Vpn -> {
                    // fd VPN 的接口由 Android 命名，地址必须与 VpnService.Builder 同源。
                    val interfaces = NetworkInterface.getNetworkInterfaces() ?: return NetworkInfoData()
                    for (intf in interfaces) {
                        if (!intf.isUp || intf.isLoopback) continue
                        for (address in intf.inetAddresses) {
                            if (address.hostAddress == RuntimeOverrideBuilder.VPN_GATEWAY) {
                                return addressInfo(intf.name, address, isTun = true)
                            }
                        }
                    }
                    NetworkInfoData()
                }

                TunMode.RootTun -> {
                    // 使用运行中 /configs 的设备名，不读可能尚未生效的设置，也不猜 fake-IP 段。
                    if (tunDevice.isBlank()) return NetworkInfoData()
                    val intf = NetworkInterface.getByName(tunDevice) ?: return NetworkInfoData()
                    if (!intf.isUp || intf.isLoopback) return NetworkInfoData()
                    networkInfo(intf.name, intf.inetAddresses.iterator(), isTun = true)
                }

                TunMode.RootTproxy -> {
                    val network = connectivityManager.activeNetwork ?: return NetworkInfoData()
                    val capabilities = connectivityManager.getNetworkCapabilities(network) ?: return NetworkInfoData()
                    if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return NetworkInfoData()
                    val links = connectivityManager.getLinkProperties(network) ?: return NetworkInfoData()
                    val name = links.interfaceName ?: return NetworkInfoData()
                    networkInfo(name, links.linkAddresses.asSequence().map { it.address }.iterator(), isTun = false)
                }
            }
        } catch (_: Exception) {
            NetworkInfoData()
        }
    }

    private fun networkInfo(name: String, addresses: Iterator<InetAddress>, isTun: Boolean): NetworkInfoData {
        var selected: InetAddress? = null
        for (address in addresses) {
            if (address.isLoopbackAddress || address.isAnyLocalAddress || address.isMulticastAddress) continue
            if (selected == null || selected.isLinkLocalAddress && !address.isLinkLocalAddress) selected = address
            if (address is Inet4Address) {
                selected = address
                break
            }
        }
        return addressInfo(name, selected ?: return NetworkInfoData(), isTun)
    }

    private fun addressInfo(name: String, address: InetAddress, isTun: Boolean): NetworkInfoData {
        val bytes = address.address
        val isLocal = address.isSiteLocalAddress || address.isLinkLocalAddress ||
                (address is Inet4Address && bytes[0].toInt() == 100 && (bytes[1].toInt() and 0xff) in 64..127) ||
                (bytes.size == 16 && (bytes[0].toInt() and 0xfe) == 0xfc)
        return NetworkInfoData(
            localIp = address.hostAddress ?: return NetworkInfoData(),
            interfaceName = name,
            addressType = when {
                isTun -> NetworkAddressType.Tun
                isLocal -> NetworkAddressType.Lan
                else -> NetworkAddressType.Wan
            },
        )
    }

    /** 应用主进程在采样间隔内占用的单核百分比。首个样本没有比较基准。 */
    @Synchronized
    fun getCpuUsage(): Float {
        val cpu = Process.getElapsedCpuTime()
        val now = SystemClock.elapsedRealtime()
        val usage = if (previousElapsed >= 0L && now > previousElapsed) {
            (cpu - previousCpuTime) * 100f / (now - previousElapsed)
        } else -1f
        previousCpuTime = cpu
        previousElapsed = now
        return usage
    }

    /** 应用主进程的 PSS，包含原生核心和与其他进程按比例分摊的共享页。 */
    fun getMemoryUsageBytes(): Long = Debug.getPss() * 1024L
}
