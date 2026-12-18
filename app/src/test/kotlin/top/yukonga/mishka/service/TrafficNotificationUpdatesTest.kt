package top.yukonga.mishka.service

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import top.yukonga.mishka.domain.model.TrafficData

class TrafficNotificationUpdatesTest {
    private val traffic = TrafficData(up = 512, down = 2048, upTotal = 1024, downTotal = 1_048_576)

    @Test
    fun firstFrameShowsProxyTotalsSpeedsAndActiveMode() {
        for (mode in listOf("VPN", "ROOT TUN", "ROOT TPROXY")) {
            val posts = mutableListOf<Pair<String, String>>()
            val updates = TrafficNotificationUpdates("Office", mode) { title, content -> posts += title to content }
            updates.update(0, traffic)
            assertEquals(listOf("Office • 1 KB↑ 1 MB↓" to "512 B/s↑ 2 KB/s↓ · $mode"), posts)
        }
    }

    @Test
    fun throttlesBeforeFormattingAndSkipsUnchangedDisplayText() {
        val posts = mutableListOf<String>()
        val updates = TrafficNotificationUpdates("Office", "ROOT TUN") { title, content -> posts += "$title $content" }
        updates.update(0, traffic)
        updates.update(4_999, traffic.copy(up = 0))
        assertEquals(1, posts.size)
        updates.update(5_000, traffic.copy(up = 0, downTotal = 1_048_577))
        assertEquals(2, posts.size)
        updates.update(10_000, traffic.copy(up = 0, downTotal = 1_048_578))
        assertEquals(2, posts.size)
        updates.update(15_000, traffic.copy(up = 0, downTotal = 2_097_152))
        assertEquals(3, posts.size)
    }

    @Test
    fun failedPostCanRetryWithIdenticalTraffic() {
        var attempts = 0
        val updates = TrafficNotificationUpdates("Office", "ROOT TPROXY") { _, _ ->
            if (++attempts == 1) error("Notification unavailable")
        }
        assertFailsWith<IllegalStateException> { updates.update(100, traffic) }
        updates.update(5_100, traffic)
        assertEquals(2, attempts)
    }
}
