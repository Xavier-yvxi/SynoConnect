package com.btproximity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class TransportChainTest {
    @Test
    fun orderedTiersMatchFiveTierPriority() {
        assertEquals(
            listOf(
                TransportTier.BLUETOOTH_6,
                TransportTier.WIFI_AWARE_NAN,
                TransportTier.WIFI_DIRECT,
                TransportTier.LAN,
                TransportTier.BLE,
            ),
            TransportChain.orderedTiers,
        )
    }

    @Test
    fun executeWithFallbackAdvancesOnUnsupportedOrFailureAndStopsOnDispatched() {
        val tried = mutableListOf<TransportTier>()
        val result = TransportChain.executeWithFallback { tier ->
            tried += tier
            when (tier) {
                TransportTier.BLUETOOTH_6, TransportTier.WIFI_AWARE_NAN -> null
                TransportTier.WIFI_DIRECT -> TransportAttempt(ok = false, tier = tier, value = "fail")
                TransportTier.LAN -> TransportAttempt(ok = true, tier = tier, value = "lan-ok")
                TransportTier.BLE -> TransportAttempt(ok = true, tier = tier, value = "ble-ok")
            }
        }
        assertTrue(result?.ok == true)
        assertEquals(TransportTier.LAN, result?.tier)
        assertEquals("lan-ok", result?.value)
        assertEquals(
            listOf(
                TransportTier.BLUETOOTH_6,
                TransportTier.WIFI_AWARE_NAN,
                TransportTier.WIFI_DIRECT,
                TransportTier.LAN,
            ),
            tried,
        )

        val stoppedTried = mutableListOf<TransportTier>()
        val stopped = TransportChain.executeWithFallback { tier ->
            stoppedTried += tier
            if (tier == TransportTier.WIFI_DIRECT) {
                TransportAttempt(ok = false, tier = tier, value = "auth-reject", stopFallback = true)
            } else {
                null
            }
        }
        assertFalse(stopped?.ok == true)
        assertEquals(
            listOf(TransportTier.BLUETOOTH_6, TransportTier.WIFI_AWARE_NAN, TransportTier.WIFI_DIRECT),
            stoppedTried,
        )
    }

    @Test
    fun buildUdpRemoteMovePacketHasExpectedHeaderAndLength() {
        val pcId = ByteArray(16) { (it + 1).toByte() }
        val key = ByteArray(32).apply { SecureRandom().nextBytes(this) }
        val pkt = InterconnectClient.buildUdpRemoteMovePacket(pcId, key, sessionId = 123, seq = 9L, dx = 12, dy = -8)
        assertEquals(57, pkt.size)
        assertEquals("BTPU", String(pkt, 0, 4, Charsets.US_ASCII))
    }
}
