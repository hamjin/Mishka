package top.yukonga.mishka.service

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import top.yukonga.mishka.platform.ProxyServiceStatus
import top.yukonga.mishka.platform.ProxyState
import top.yukonga.mishka.platform.TunMode
import top.yukonga.mishka.platform.canRestore
import top.yukonga.mishka.platform.rebootedSince

class BootRestoreTest {
    @Test
    fun allModesRequireBothOptInAndAPreviouslyRunningSession() {
        for (mode in TunMode.entries) {
            val stopped = ProxyServiceStatus(ProxyState.Stopped, tunMode = mode)
            assertTrue(stopped.canRestore(wasRunning = true, enabled = true))
            assertFalse(stopped.canRestore(wasRunning = false, enabled = true))
            assertFalse(stopped.canRestore(wasRunning = true, enabled = false))
            assertTrue(stopped.copy(state = ProxyState.Error).canRestore(wasRunning = true, enabled = true))
        }
    }

    @Test
    fun delayedBroadcastCanSupersedeAttachButCannotRestartAnActiveSession() {
        for (state in listOf(ProxyState.Starting, ProxyState.Running, ProxyState.Stopping)) {
            assertFalse(ProxyServiceStatus(state).canRestore(wasRunning = true, enabled = true))
        }
        for (mode in listOf(TunMode.RootTun, TunMode.RootTproxy)) {
            val attaching = ProxyServiceStatus(ProxyState.Starting, tunMode = mode, attachOnly = true)
            assertTrue(attaching.canRestore(wasRunning = true, enabled = true))
            assertFalse(attaching.canRestore(wasRunning = false, enabled = true))
        }
    }

    @Test
    fun activityFallbackRequiresEvidenceOfAReboot() {
        assertTrue(rebootedSince(previous = 40, current = 41))
        assertFalse(rebootedSince(previous = 41, current = 41))
        assertFalse(rebootedSince(previous = -1, current = 41))
        assertFalse(rebootedSince(previous = 41, current = -1))
    }

    @Test
    fun shutdownAndFailedAttachPreserveTheRestoreRecordButStopWins() {
        assertFalse(shouldClearRunning(explicitStop = false, shuttingDown = true, attachOnly = false))
        assertFalse(shouldClearRunning(explicitStop = false, shuttingDown = false, attachOnly = true))
        assertTrue(shouldClearRunning(explicitStop = true, shuttingDown = true, attachOnly = true))
        assertTrue(shouldClearRunning(explicitStop = true, shuttingDown = false, attachOnly = false))
        assertTrue(shouldClearRunning(explicitStop = false, shuttingDown = false, attachOnly = false))
    }

    @Test
    fun restorationRetriesAreBounded() {
        val attempts = generateSequence(RestoreAttempt.Initial) { it.next() }.take(4)
        assertEquals(listOf(0L, 3_000L, 10_000L), attempts.map { it.delayMs }.toList())
    }
}
