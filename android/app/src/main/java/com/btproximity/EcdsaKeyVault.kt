package com.btproximity

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.annotation.RequiresApi
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * 协议 v2 (BTP2) 硬件密钥库：在 Android Keystore (优先 StrongBox，回退 TEE) 内生成
 * 不可导出的 ECDSA P-256 密钥对。私钥永不离开安全硬件，PC 端仅保存导出的 SPKI 公钥。
 */
object EcdsaKeyVault {
    private const val ALIAS = "btp_ecdsa_p256_v2"
    private const val KS_PROVIDER = "AndroidKeyStore"
    const val VERSION: Byte = 2
    const val FLAG_UNLOCKED: Byte = 0x01
    private val LABEL = "BTP2-RESP".toByteArray(Charsets.US_ASCII)

    @RequiresApi(Build.VERSION_CODES.P)
    private object StrongBoxHelper {
        fun tryGenerateStrongBox(alias: String, provider: String): Boolean {
            return try {
                val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, provider)
                val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setIsStrongBoxBacked(true)
                    .build()
                kpg.initialize(spec)
                kpg.generateKeyPair()
                true
            } catch (_: StrongBoxUnavailableException) {
                false
            } catch (_: Exception) {
                false
            }
        }
    }

    private fun ks(): KeyStore = KeyStore.getInstance(KS_PROVIDER).apply { load(null) }

    @Synchronized
    fun hasKey(): Boolean = try {
        ks().containsAlias(ALIAS)
    } catch (_: Exception) {
        false
    }

    @Synchronized
    fun ensureKeyPair(): Boolean {
        if (hasKey()) return true
        // 优先尝试 StrongBox 独立安全芯片，不支持时自动回退到 TEE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            StrongBoxHelper.tryGenerateStrongBox(ALIAS, KS_PROVIDER)
        ) {
            return true
        }
        return try {
            generateTeeKeyPair()
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun generateTeeKeyPair() {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KS_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()
        kpg.initialize(spec)
        kpg.generateKeyPair()
    }

    private fun encodePublicKeyCode(pcId: ByteArray): String? {
        if (pcId.size != 16) return null
        return try {
            val spki = ks().getCertificate(ALIAS)?.publicKey?.encoded ?: return null
            if (spki.isEmpty() || spki.size > 512) return null
            val buf = ByteArray(1 + 16 + 2 + spki.size)
            buf[0] = VERSION
            pcId.copyInto(buf, 1)
            buf[17] = ((spki.size shr 8) and 0xFF).toByte()
            buf[18] = (spki.size and 0xFF).toByte()
            spki.copyInto(buf, 19)
            val b64 = Base64.getUrlEncoder().withoutPadding().encodeToString(buf)
            "btp2pub:$b64"
        } catch (_: Exception) {
            null
        }
    }

    /** 仅导出已存在的 v2 公钥，不触发新密钥生成（适合状态刷新路径）。 */
    @Synchronized
    fun exportExistingPublicKeyCode(pcId: ByteArray): String? {
        if (pcId.size != 16 || !hasKey()) return null
        return encodePublicKeyCode(pcId)
    }

    /** 导出仅含公钥的配对码：btp2pub:<Base64Url(ver=2 | pcId(16) | spkiLen(2 BE) | spki)> */
    @Synchronized
    fun exportPublicKeyCode(pcId: ByteArray): String? {
        if (pcId.size != 16 || !ensureKeyPair()) return null
        return encodePublicKeyCode(pcId)
    }

    /** 使用 TEE / StrongBox 内的私钥对 BTP2 挑战进行 ECDSA-SHA256 (DER) 签名。 */
    @Synchronized
    fun signChallenge(pcId: ByteArray, challenge: ByteArray, unlocked: Boolean): ByteArray? {
        if (challenge.size != BtpProtocol.CHALLENGE_LEN || challenge[0] != VERSION || pcId.size != 16) {
            return null
        }
        return try {
            val priv = ks().getKey(ALIAS, null) as? PrivateKey ?: return null
            val flags: Byte = if (unlocked) FLAG_UNLOCKED else 0
            val payload = LABEL + pcId + challenge + byteArrayOf(flags)
            val derSig = Signature.getInstance("SHA256withECDSA").run {
                initSign(priv)
                update(payload)
                sign()
            }
            if (derSig.isEmpty() || derSig.size > 255) return null
            byteArrayOf(VERSION, flags, derSig.size.toByte()) + derSig
        } catch (_: Exception) {
            null
        }
    }

    @Synchronized
    fun securityLevelLabel(): String {
        if (!hasKey()) return "未生成"
        return try {
            val priv = ks().getKey(ALIAS, null) as? PrivateKey ?: return "Android Keystore"
            val factory = KeyFactory.getInstance(priv.algorithm, KS_PROVIDER)
            val info = factory.getKeySpec(priv, KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox 独立安全芯片"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE 硬件可信执行环境"
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "软件 Keystore"
                    else -> "Android Keystore"
                }
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) "TEE 硬件可信执行环境" else "软件 Keystore"
            }
        } catch (_: Exception) {
            "Android Keystore"
        }
    }

    @Synchronized
    fun deleteKey() {
        try {
            val store = ks()
            if (store.containsAlias(ALIAS)) store.deleteEntry(ALIAS)
        } catch (_: Exception) {
        }
    }
}
