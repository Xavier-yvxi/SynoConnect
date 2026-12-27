package com.btproximity

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.security.MessageDigest
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class IpSyncProtocolTest {
    private val key = ByteArray(32) { (it + 0x10).toByte() }
    private val pcId = ByteArray(16) { (it + 1).toByte() }
    private val nonce = ByteArray(16) { (0xA0 + it).toByte() }

    private fun hmac(msg: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(msg)
        }

    @Test
    fun ipSyncUuid_matchesSequentialBaseUuid() {
        assertEquals(UUID.fromString("b7d1a0c2-5e3f-4a6b-9c8d-1f2e3a4b5c70"), BtpProtocol.IP_SYNC_UUID)
    }

    @Test
    fun pcIpSyncPacket_roundTripAndTamperRejection() {
        val ipBytes = BtpProtocol.ipv4ToBytes("192.168.10.42")!!
        val pkt = BtpProtocol.buildPcIpSyncPacket(pcId, ipBytes, ::hmac)
        assertEquals(59, pkt.size)
        assertEquals("BTP1-IP", String(pkt, 0, 7, Charsets.US_ASCII))

        assertEquals("192.168.10.42", BtpProtocol.verifyAndParsePcIpSync(pkt, pcId, ::hmac))

        // Tampered MAC
        val badMac = pkt.copyOf().also { it[58] = (it[58].toInt() xor 0xFF).toByte() }
        assertNull(BtpProtocol.verifyAndParsePcIpSync(badMac, pcId, ::hmac))

        // Wrong pcId
        val wrongPcId = pcId.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertNull(BtpProtocol.verifyAndParsePcIpSync(pkt, wrongPcId, ::hmac))

        // Loopback / link-local IP rejected even if signed
        val loopbackPkt = BtpProtocol.buildPcIpSyncPacket(pcId, byteArrayOf(127, 0, 0, 1), ::hmac)
        assertNull(BtpProtocol.verifyAndParsePcIpSync(loopbackPkt, pcId, ::hmac))
        val linkLocalPkt = BtpProtocol.buildPcIpSyncPacket(pcId, byteArrayOf(169.toByte(), 254.toByte(), 1, 2), ::hmac)
        assertNull(BtpProtocol.verifyAndParsePcIpSync(linkLocalPkt, pcId, ::hmac))
    }

    @Test
    fun phoneIpSyncPacket_exact61ByteWireLayout() {
        val ipBytes = BtpProtocol.ipv4ToBytes("192.168.10.88")!!
        val pkt = BtpProtocol.buildPhoneIpSyncPacket(pcId, ipBytes, ::hmac)
        assertEquals(61, pkt.size)
        assertEquals("BTP1-PHIP", String(pkt, 0, 9, Charsets.US_ASCII))
        assertArrayEquals(pcId, pkt.copyOfRange(9, 25))
        assertArrayEquals(ipBytes, pkt.copyOfRange(25, 29))
        val expectedMac = hmac(pkt.copyOfRange(0, 29))
        assertTrue(MessageDigest.isEqual(expectedMac, pkt.copyOfRange(29, 61)))
    }

    @Test
    fun pcDiscoveryRequestAndResponse_exactWireLayoutAndTamperRejection() {
        val ts = 1734864000123L
        val req = BtpProtocol.buildPcDiscoveryRequest(pcId, nonce, ts, ::hmac)
        assertEquals(83, req.size)
        assertEquals("BTP1-PCDISC", String(req, 0, 11, Charsets.US_ASCII))
        assertArrayEquals(pcId, req.copyOfRange(11, 27))
        assertArrayEquals(nonce, req.copyOfRange(27, 43))
        val expectedReqMac = hmac(req.copyOfRange(0, 51))
        assertArrayEquals(expectedReqMac, req.copyOfRange(51, 83))

        // Build PC response: "BTP1-PCHERE"(11) | port(2 BE) | mac(32) = 45B
        val port = 47822
        val macInput = "BTP1-PCHERE".toByteArray(Charsets.US_ASCII) +
            pcId +
            nonce +
            byteArrayOf(((port ushr 8) and 0xFF).toByte(), (port and 0xFF).toByte())
        assertEquals(45, macInput.size)
        val respMac = hmac(macInput)
        val resp = "BTP1-PCHERE".toByteArray(Charsets.US_ASCII) +
            byteArrayOf(((port ushr 8) and 0xFF).toByte(), (port and 0xFF).toByte()) +
            respMac
        assertEquals(45, resp.size)

        val verifiedPort = BtpProtocol.verifyPcDiscoveryResponse(resp, pcId, nonce, ::hmac)
        assertNotNull(verifiedPort)
        assertEquals(47822, verifiedPort)

        // Tampered response MAC or wrong nonce must fail
        val badResp = resp.copyOf().also { it[44] = (it[44].toInt() xor 0xFF).toByte() }
        assertNull(BtpProtocol.verifyPcDiscoveryResponse(badResp, pcId, nonce, ::hmac))
        val wrongNonce = nonce.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertNull(BtpProtocol.verifyPcDiscoveryResponse(resp, pcId, wrongNonce, ::hmac))
    }

    @Test
    fun pcStateSyncPacket_58ByteLayoutVerifyAndTamperRejection() {
        for (state in listOf(
            BtpProtocol.PC_STATE_UNKNOWN,
            BtpProtocol.PC_STATE_UNLOCKED,
            BtpProtocol.PC_STATE_LOCKED,
        )) {
            val pkt = BtpProtocol.buildPcStatePacket(pcId, state, ::hmac)
            assertEquals(58, pkt.size)
            assertEquals("BTP1-PCST", String(pkt, 0, 9, Charsets.US_ASCII))
            assertArrayEquals(pcId, pkt.copyOfRange(9, 25))
            assertEquals(state, pkt[25])
            assertArrayEquals(hmac(pkt.copyOfRange(0, 26)), pkt.copyOfRange(26, 58))
            assertEquals(state, BtpProtocol.verifyAndParsePcState(pkt, pcId, ::hmac))
        }

        val lockedPkt = BtpProtocol.buildPcStatePacket(pcId, BtpProtocol.PC_STATE_LOCKED, ::hmac)
        // Tampered MAC
        val badMac = lockedPkt.copyOf().also { it[57] = (it[57].toInt() xor 0xFF).toByte() }
        assertNull(BtpProtocol.verifyAndParsePcState(badMac, pcId, ::hmac))

        // Wrong pcId
        val wrongPcId = pcId.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertNull(BtpProtocol.verifyAndParsePcState(lockedPkt, wrongPcId, ::hmac))

        // Invalid state byte (3) even if MAC were recomputed
        val badState = lockedPkt.copyOf().also {
            it[25] = 3
            hmac(it.copyOfRange(0, 26)).copyInto(it, 26)
        }
        assertNull(BtpProtocol.verifyAndParsePcState(badState, pcId, ::hmac))
    }

    private fun assertTrue(cond: Boolean) = org.junit.Assert.assertTrue(cond)
}
