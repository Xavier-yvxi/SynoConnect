package com.btproximity

import java.net.Inet4Address
import java.net.InetAddress
import java.security.MessageDigest
import java.util.UUID

/** 与 docs/protocol.md 对应。纯 Kotlin,无 Android 依赖,可在 JVM 单测。 */
object BtpProtocol {
    const val VERSION: Byte = 1
    const val CHALLENGE_LEN = 25
    const val FLAG_UNLOCKED: Byte = 0x01

    val SERVICE_UUID: UUID = UUID.fromString("b7d1a0c2-5e3f-4a6b-9c8d-1f2e3a4b5c6d")
    val CHALLENGE_UUID: UUID = UUID.fromString("b7d1a0c2-5e3f-4a6b-9c8d-1f2e3a4b5c6e")
    val RESPONSE_UUID: UUID = UUID.fromString("b7d1a0c2-5e3f-4a6b-9c8d-1f2e3a4b5c6f")
    val IP_SYNC_UUID: UUID = UUID.fromString("b7d1a0c2-5e3f-4a6b-9c8d-1f2e3a4b5c70")
    val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

    private val LABEL = "BTP1-RESP".toByteArray(Charsets.US_ASCII)

    val IP_SYNC_PC_LABEL: ByteArray = "BTP1-IP".toByteArray(Charsets.US_ASCII)       // 7B
    val IP_SYNC_PHONE_LABEL: ByteArray = "BTP1-PHIP".toByteArray(Charsets.US_ASCII)  // 9B
    const val IP_SYNC_PC_LEN = 7 + 16 + 4 + 32                                       // 59B
    const val IP_SYNC_PHONE_LEN = 9 + 16 + 4 + 32                                    // 61B

    val PC_DISC_REQ_MAGIC: ByteArray = "BTP1-PCDISC".toByteArray(Charsets.US_ASCII)  // 11B
    val PC_DISC_RESP_MAGIC: ByteArray = "BTP1-PCHERE".toByteArray(Charsets.US_ASCII) // 11B
    const val PC_DISC_REQ_SIGNED_LEN = 11 + 16 + 16 + 8                              // 51B
    const val PC_DISC_REQ_LEN = PC_DISC_REQ_SIGNED_LEN + 32                          // 83B
    const val PC_DISC_RESP_LEN = 11 + 2 + 32                                         // 45B

    val PC_STATE_LABEL: ByteArray = "BTP1-PCST".toByteArray(Charsets.US_ASCII)       // 9B
    const val PC_STATE_LEN = 9 + 16 + 1 + 32                                         // 58B
    const val PC_STATE_UNKNOWN: Byte = 0
    const val PC_STATE_UNLOCKED: Byte = 1
    const val PC_STATE_LOCKED: Byte = 2

    val UNBIND_LABEL: ByteArray = "BTP1-UNBD".toByteArray(Charsets.US_ASCII)         // 9B
    const val UNBIND_MIN_LEN = 9 + 16                                                // 25B

    /** 解析电脑端 BLE 解绑通知帧: "BTP1-UNBD"(9) | revokedPcId(16) | machineNameUtf8(<=32B)。 */
    fun parseUnbindNotice(packet: ByteArray): Pair<ByteArray, String>? {
        if (packet.size < UNBIND_MIN_LEN || packet.size > UNBIND_MIN_LEN + 32) return null
        for (i in UNBIND_LABEL.indices) {
            if (packet[i] != UNBIND_LABEL[i]) return null
        }
        val pcId = packet.copyOfRange(UNBIND_LABEL.size, UNBIND_MIN_LEN)
        val name = if (packet.size > UNBIND_MIN_LEN) {
            String(packet, UNBIND_MIN_LEN, packet.size - UNBIND_MIN_LEN, Charsets.UTF_8).trim()
        } else {
            ""
        }
        return pcId to name
    }

    /** 将点分十进制 IPv4 文本转为 4 字节网络序；非法或非 IPv4 返回 null。 */
    fun ipv4ToBytes(ip: String?): ByteArray? {
        if (ip.isNullOrBlank()) return null
        return try {
            val addr = InetAddress.getByName(ip.trim())
            if (addr is Inet4Address) addr.address else null
        } catch (_: Exception) {
            null
        }
    }

    /** 校验 4 字节 IPv4 是否为可用的单播地址（排除 0.0.0.0 / 255.255.255.255 / 127.x / 169.254.x）。 */
    fun formatValidLanIpv4(bytes: ByteArray, offset: Int = 0): String? {
        if (offset < 0 || offset + 4 > bytes.size) return null
        val b0 = bytes[offset].toInt() and 0xFF
        val b1 = bytes[offset + 1].toInt() and 0xFF
        val b2 = bytes[offset + 2].toInt() and 0xFF
        val b3 = bytes[offset + 3].toInt() and 0xFF
        if (b0 == 0 || b0 == 127 || b0 >= 224) return null
        if (b0 == 169 && b1 == 254) return null
        if (b0 == 255 && b1 == 255 && b2 == 255 && b3 == 255) return null
        return "$b0.$b1.$b2.$b3"
    }

    /** 构造并校验 BLE PC->Phone IP 同步帧 (59B): "BTP1-IP"(7) | pcId(16) | pcIpv4(4) | mac(32)。 */
    fun buildPcIpSyncPacket(
        pcId: ByteArray,
        pcIpv4: ByteArray,
        hmac: (ByteArray) -> ByteArray,
    ): ByteArray {
        require(pcId.size == 16 && pcIpv4.size == 4) { "Invalid pcId or pcIpv4 length" }
        val out = ByteArray(IP_SYNC_PC_LEN)
        IP_SYNC_PC_LABEL.copyInto(out, 0)
        pcId.copyInto(out, 7)
        pcIpv4.copyInto(out, 23)
        val mac = hmac(out.copyOfRange(0, 27))
        require(mac.size == 32) { "mac must be 32 bytes" }
        mac.copyInto(out, 27)
        return out
    }

    /** 校验并解析 BLE PC->Phone IP 同步帧 (59B)，失败返回 null。 */
    fun verifyAndParsePcIpSync(
        packet: ByteArray,
        expectedPcId: ByteArray,
        hmac: (ByteArray) -> ByteArray,
    ): String? {
        if (packet.size != IP_SYNC_PC_LEN || expectedPcId.size != 16) return null
        for (i in IP_SYNC_PC_LABEL.indices) {
            if (packet[i] != IP_SYNC_PC_LABEL[i]) return null
        }
        val pktPcId = packet.copyOfRange(7, 23)
        if (!MessageDigest.isEqual(expectedPcId, pktPcId)) return null
        val mac = try {
            hmac(packet.copyOfRange(0, 27))
        } catch (_: Exception) {
            return null
        }
        if (mac.size != 32 || !MessageDigest.isEqual(mac, packet.copyOfRange(27, 59))) return null
        return formatValidLanIpv4(packet, 23)
    }

    /** 构造 BLE Phone->PC IP 同步帧 (61B): "BTP1-PHIP"(9) | pcId(16) | phoneIpv4(4) | mac(32)。 */
    fun buildPhoneIpSyncPacket(
        pcId: ByteArray,
        phoneIpv4: ByteArray,
        hmac: (ByteArray) -> ByteArray,
    ): ByteArray {
        require(pcId.size == 16 && phoneIpv4.size == 4) { "Invalid pcId or phoneIpv4 length" }
        val out = ByteArray(IP_SYNC_PHONE_LEN)
        IP_SYNC_PHONE_LABEL.copyInto(out, 0)
        pcId.copyInto(out, 9)
        phoneIpv4.copyInto(out, 25)
        val mac = hmac(out.copyOfRange(0, 29))
        require(mac.size == 32) { "mac must be 32 bytes" }
        mac.copyInto(out, 29)
        return out
    }

    /** 构造 Phone->PC UDP 发现请求 (83B): "BTP1-PCDISC"(11) | pcId(16) | nonce(16) | ts(8 BE) | mac(32)。 */
    fun buildPcDiscoveryRequest(
        pcId: ByteArray,
        nonce: ByteArray,
        tsMs: Long,
        hmac: (ByteArray) -> ByteArray,
    ): ByteArray {
        require(pcId.size == 16 && nonce.size == 16) { "Invalid pcId or nonce length" }
        val out = ByteArray(PC_DISC_REQ_LEN)
        PC_DISC_REQ_MAGIC.copyInto(out, 0)
        pcId.copyInto(out, 11)
        nonce.copyInto(out, 27)
        for (i in 0 until 8) {
            out[43 + i] = ((tsMs ushr ((7 - i) * 8)) and 0xFFL).toByte()
        }
        val mac = hmac(out.copyOfRange(0, PC_DISC_REQ_SIGNED_LEN))
        require(mac.size == 32) { "mac must be 32 bytes" }
        mac.copyInto(out, PC_DISC_REQ_SIGNED_LEN)
        return out
    }

    /** 校验 PC->Phone UDP 发现响应 (45B): "BTP1-PCHERE"(11) | port(2 BE) | mac(32)，返回端口或 null。 */
    fun verifyPcDiscoveryResponse(
        packet: ByteArray,
        expectedPcId: ByteArray,
        nonce: ByteArray,
        hmac: (ByteArray) -> ByteArray,
    ): Int? {
        if (packet.size != PC_DISC_RESP_LEN || expectedPcId.size != 16 || nonce.size != 16) return null
        for (i in PC_DISC_RESP_MAGIC.indices) {
            if (packet[i] != PC_DISC_RESP_MAGIC[i]) return null
        }
        val port = ((packet[11].toInt() and 0xFF) shl 8) or (packet[12].toInt() and 0xFF)
        if (port !in 1..65535) return null
        val macInput = ByteArray(11 + 16 + 16 + 2)
        PC_DISC_RESP_MAGIC.copyInto(macInput, 0)
        expectedPcId.copyInto(macInput, 11)
        nonce.copyInto(macInput, 27)
        macInput[43] = packet[11]
        macInput[44] = packet[12]
        val expectedMac = try {
            hmac(macInput)
        } catch (_: Exception) {
            return null
        }
        if (expectedMac.size != 32 || !MessageDigest.isEqual(expectedMac, packet.copyOfRange(13, 45))) {
            return null
        }
        return port
    }

    /** 构造 BLE PC->Phone 锁屏状态同步帧 (58B): "BTP1-PCST"(9) | pcId(16) | state(1) | mac(32)。 */
    fun buildPcStatePacket(
        pcId: ByteArray,
        state: Byte,
        hmac: (ByteArray) -> ByteArray,
    ): ByteArray {
        require(pcId.size == 16) { "Invalid pcId length" }
        require(state == PC_STATE_UNKNOWN || state == PC_STATE_UNLOCKED || state == PC_STATE_LOCKED) {
            "Invalid PC state: $state"
        }
        val out = ByteArray(PC_STATE_LEN)
        PC_STATE_LABEL.copyInto(out, 0)
        pcId.copyInto(out, 9)
        out[25] = state
        val mac = hmac(out.copyOfRange(0, 26))
        require(mac.size == 32) { "mac must be 32 bytes" }
        mac.copyInto(out, 26)
        return out
    }

    /** 校验并解析 BLE PC->Phone 锁屏状态同步帧 (58B)，返回 0/1/2 或 null。 */
    fun verifyAndParsePcState(
        packet: ByteArray,
        expectedPcId: ByteArray,
        hmac: (ByteArray) -> ByteArray,
    ): Byte? {
        if (packet.size != PC_STATE_LEN || expectedPcId.size != 16) return null
        for (i in PC_STATE_LABEL.indices) {
            if (packet[i] != PC_STATE_LABEL[i]) return null
        }
        if (!MessageDigest.isEqual(expectedPcId, packet.copyOfRange(9, 25))) return null
        val state = packet[25]
        if (state != PC_STATE_UNKNOWN && state != PC_STATE_UNLOCKED && state != PC_STATE_LOCKED) {
            return null
        }
        val mac = try {
            hmac(packet.copyOfRange(0, 26))
        } catch (_: Exception) {
            return null
        }
        if (mac.size != 32 || !MessageDigest.isEqual(mac, packet.copyOfRange(26, 58))) return null
        return state
    }

    /**
     * 手机侧应答。hmac 由调用方提供(生产环境为 Android Keystore 中的密钥)。
     * 挑战格式不对返回 null。
     */
    fun respond(hmac: (ByteArray) -> ByteArray, pcId: ByteArray, challenge: ByteArray, unlocked: Boolean): ByteArray? {
        if (challenge.size != CHALLENGE_LEN || challenge[0] != VERSION || pcId.size != 16) return null
        val flags: Byte = if (unlocked) FLAG_UNLOCKED else 0
        val mac = hmac(LABEL + pcId + challenge + byteArrayOf(flags))
        return byteArrayOf(VERSION, flags) + mac
    }

    class Pairing(val pcId: ByteArray, val key: ByteArray, val computerModel: String? = null)

    /** 文本是否包含 btp1: 配对串（内含明文 32 字节配对密钥），这类文本不得同步到电脑剪贴板或预览。 */
    fun isPairingSecretText(text: String?): Boolean =
        text != null && text.contains(PREFIX, ignoreCase = true)

    /** 配对串期望长度:"btp1:" 之后 Base64Url 无填充共 66 个字符(49 字节)。 */
    const val CODE_BODY_LEN = 66
    private const val PREFIX = "btp1:"

    private fun ignorable(ch: Char) =
        Character.isWhitespace(ch) || Character.isISOControl(ch) || ch in '\u200B'..'\u200F' || ch == '\uFEFF' || ch == '\u2060'

    private fun isB64(ch: Char) = (ch.code < 128 && ch.isLetterOrDigit()) || ch == '-' || ch == '_' || ch == '+' || ch == '/'

    /** 提取结果:body 为 btp1: 之后的合法字符(最多 66 个,自动跳过空白与零宽字符),stop 为提前遇到的非法字符。 */
    private class Extracted(val hasPrefix: Boolean, val body: String, val stop: Char?)

    private fun extract(text: String): Extracted {
        val t = text.replace('\uFF1A', ':')
        val at = t.indexOf(PREFIX, ignoreCase = true)
        if (at < 0) return Extracted(false, "", null)
        val sb = StringBuilder()
        var stop: Char? = null
        for (ch in t.substring(at + PREFIX.length)) {
            if (ignorable(ch)) continue
            if (sb.length >= CODE_BODY_LEN) break          // 多余的内容(含填充 =、后续文字)直接忽略
            if (isB64(ch)) sb.append(ch) else { stop = ch; break }
        }
        return Extracted(true, sb.toString(), stop)
    }

    internal fun normalize(text: String): String {
        val e = extract(text)
        return if (e.hasPrefix) PREFIX + e.body else text.filterNot { ignorable(it) }
    }

    /** 解析失败原因;成功返回 null。给界面显示用。 */
    fun explain(text: String): String? {
        if (text.isBlank()) return "输入框是空的"
        val e = extract(text)
        if (!e.hasPrefix) return "没有找到 btp1: 开头(当前开头:${text.filterNot { ignorable(it) }.take(8)})"
        if (e.body.length != CODE_BODY_LEN) {
            val why = if (e.stop != null) "在第 ${e.body.length + 1} 个字符处遇到非法字符 '${e.stop}'" else "字符数不够"
            return "长度不对:应为 $CODE_BODY_LEN 个字符,实际只有 ${e.body.length} 个($why)。请确认复制完整,不要手打。"
        }
        val p = parsePairing(text) ?: return "版本不匹配或内容损坏"
        p.key.fill(0)
        return null
    }

    /** 解析 "btp1:" + Base64Url(ver(1)=1 | pcId(16) | K(32))。对空白、全角冒号、多余前后文本、Base64 填充都宽容。 */
    fun parsePairing(text: String): Pairing? {
        val e = extract(text)
        if (!e.hasPrefix || e.body.length != CODE_BODY_LEN) return null
        val raw = try {
            java.util.Base64.getUrlDecoder().decode(e.body.replace('+', '-').replace('/', '_'))
        } catch (_: IllegalArgumentException) {
            return null
        }
        return try {
            if (raw.size != 1 + 16 + 32 || raw[0] != VERSION) return null
            val computerModel = text.lineSequence()
                .firstOrNull { it.startsWith("pc-model: ") }
                ?.removePrefix("pc-model: ")?.trim()
                ?.takeIf { it.length in 1..80 && it.none { ch -> ch.isISOControl() } }
            Pairing(raw.copyOfRange(1, 17), raw.copyOfRange(17, 49), computerModel)
        } finally {
            raw.fill(0)
        }
    }
}