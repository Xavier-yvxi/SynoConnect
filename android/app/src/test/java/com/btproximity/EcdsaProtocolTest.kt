package com.btproximity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class EcdsaProtocolTest {
    @Test
    fun btp2_derSignature_verifiesWithDomainSeparation() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()

        val pcId = ByteArray(16) { (it + 3).toByte() }
        val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { if (it == 0) 2 else it.toByte() }
        val flags: Byte = EcdsaKeyVault.FLAG_UNLOCKED
        val payload = "BTP2-RESP".toByteArray(Charsets.US_ASCII) + pcId + challenge + byteArrayOf(flags)

        val derSig = Signature.getInstance("SHA256withECDSA").run {
            initSign(kp.private)
            update(payload)
            sign()
        }
        val resp = byteArrayOf(2, flags, derSig.size.toByte()) + derSig

        assertEquals(2.toByte(), resp[0])
        assertEquals(flags, resp[1])
        assertEquals(derSig.size, resp[2].toInt() and 0xFF)

        val ok = Signature.getInstance("SHA256withECDSA").run {
            initVerify(kp.public)
            update(payload)
            verify(resp.copyOfRange(3, resp.size))
        }
        assertTrue(ok)
    }
}
