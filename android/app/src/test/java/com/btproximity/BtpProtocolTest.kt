package com.btproximity

import org.junit.Assert.*
import org.junit.Test
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class BtpProtocolTest {
    private val key = ByteArray(32) { it.toByte() }
    private val pcId = ByteArray(16) { (100 + it).toByte() }
    private val challenge = ByteArray(25).also { c -> c[0] = 1; for (i in 1 until 25) c[i] = (i * 3).toByte() }
    private val hmac = { m: ByteArray -> Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(m) } }

    private fun hex(b: ByteArray) = b.joinToString("") { "%02X".format(it) }

    @Test fun pairingAcceptsOptionalComputerModel() {
        val payload = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(byteArrayOf(1) + pcId + key)
        val old = BtpProtocol.parsePairing("btp1:$payload")!!
        val named = BtpProtocol.parsePairing("btp1:$payload\npc-model: ThinkPad T14 Gen 5")!!
        assertNull(old.computerModel)
        assertEquals("ThinkPad T14 Gen 5", named.computerModel)
        assertArrayEquals(old.pcId, named.pcId)
        assertArrayEquals(old.key, named.key)
    }

    @Test fun matchesCSharpVector() {
        // 该向量由 PC 端(C#/PowerShell)独立计算得到,保证两端实现一致
        val r = BtpProtocol.respond(hmac, pcId, challenge, true)!!
        assertEquals(34, r.size)
        assertEquals(1, r[0].toInt()); assertEquals(1, r[1].toInt())
        assertEquals("2FDC9273F2EE3901058A52EA8995ACB022585B181B1C85DBCD6B6D060E22C7D3", hex(r.copyOfRange(2, 34)))
    }

    @Test fun lockedFlagChangesMac() {
        val a = BtpProtocol.respond(hmac, pcId, challenge, true)!!
        val b = BtpProtocol.respond(hmac, pcId, challenge, false)!!
        assertEquals(0, b[1].toInt())
        assertFalse(a.copyOfRange(2, 34).contentEquals(b.copyOfRange(2, 34)))
    }

    @Test fun rejectsBadChallenge() {
        assertNull(BtpProtocol.respond(hmac, pcId, ByteArray(10), true))
        assertNull(BtpProtocol.respond(hmac, pcId, challenge.copyOf().also { it[0] = 2 }, true))
        assertNull(BtpProtocol.respond(hmac, ByteArray(8), challenge, true))
    }

    @Test fun parsesPairing() {
        val raw = byteArrayOf(1) + pcId + key
        val s = "btp1:" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
        val p = BtpProtocol.parsePairing(s)!!
        assertArrayEquals(pcId, p.pcId); assertArrayEquals(key, p.key)
        assertNull(BtpProtocol.parsePairing("btp1:xx"))
        assertNull(BtpProtocol.parsePairing("hello"))
    }

    private val good: String get() =
        "btp1:" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(byteArrayOf(1) + pcId + key)

    @Test fun toleratesWhitespaceNewlinesAndZeroWidth() {
        val s = good
        val messy = " " + s.substring(0, 20) + "\n" + s.substring(20, 40) + "\u200B " + s.substring(40) + "\r\n"
        assertNotNull(BtpProtocol.parsePairing(messy))
    }

    @Test fun toleratesFullWidthColonPaddingAndSurroundingText() {
        val s = good
        assertNotNull(BtpProtocol.parsePairing(s.replace("btp1:", "btp1\uFF1A")))
        assertNotNull(BtpProtocol.parsePairing(s + "=="))
        assertNotNull(BtpProtocol.parsePairing("配对串:$s 请粘贴"))
        assertNotNull(BtpProtocol.parsePairing("BTP1:" + s.removePrefix("btp1:")))
    }

    @Test fun explainsFailures() {
        assertNull(BtpProtocol.explain(good))
        assertTrue(BtpProtocol.explain("")!!.contains("空"))
        assertTrue(BtpProtocol.explain("hello")!!.contains("btp1:"))
        assertTrue(BtpProtocol.explain(good.dropLast(5))!!.contains("长度"))
        assertTrue(BtpProtocol.explain("btp1:" + "!".repeat(66))!!.contains("非法"))
        val badVer = "btp1:" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(byteArrayOf(9) + pcId + key)
        assertNull(BtpProtocol.parsePairing(badVer))
        assertTrue(BtpProtocol.explain(badVer)!!.contains("版本"))
    }
}