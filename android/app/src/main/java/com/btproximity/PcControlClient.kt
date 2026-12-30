package com.btproximity

import android.content.Context
import com.btproximity.KeyVault.manualPcIp
import java.io.EOFException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.TimeUnit

enum class RemoteCommand(val code: Byte, val wireName: String) {
    STATUS(1, "status"),
    LOCK_NOW(2, "lock_now"),
    KEEP_ALIVE_15M(3, "keep_alive_15m"),
    UNLOCK_ONCE(4, "unlock_once"),
    LOW_BATTERY_PAUSE(5, "low_battery_pause"),
    LOW_BATTERY_RESUME(6, "low_battery_resume"),
    REQUEST_WIFI_DIRECT(7, "request_wifi_direct");

    companion object {
        fun fromWireName(name: String?): RemoteCommand? {
            if (name.isNullOrBlank()) return null
            return when (name.trim().lowercase(Locale.ROOT)) {
                "status" -> STATUS
                "lock_now", "lock", "locknow" -> LOCK_NOW
                "keep_alive_15m", "keepalive15m", "keep_alive" -> KEEP_ALIVE_15M
                "unlock_once", "unlock", "unlockonce" -> UNLOCK_ONCE
                "low_battery_pause" -> LOW_BATTERY_PAUSE
                "low_battery_resume" -> LOW_BATTERY_RESUME
                "request_wifi_direct" -> REQUEST_WIFI_DIRECT
                else -> null
            }
        }
    }
}

data class RemoteStatusSnapshot(
    val state: String,
    val locked: Boolean,
    val source: String,
    val rssi: Int?,
    val keepAliveSeconds: Int,
    val ok: Boolean,
    val message: String?,
    val lowBatteryPaused: Boolean = false,
    val transport: String? = null,
) {
    fun toJson(): String {
        val sb = StringBuilder(160)
        sb.append('{')
        sb.append("\"ok\":").append(ok)
        sb.append(",\"state\":").append(MiniJson.quote(state))
        sb.append(",\"locked\":").append(locked)
        sb.append(",\"source\":").append(MiniJson.quote(source))
        sb.append(",\"rssi\":").append(rssi?.toString() ?: "null")
        sb.append(",\"keepAliveSeconds\":").append(keepAliveSeconds)
        sb.append(",\"lowBatteryPaused\":").append(lowBatteryPaused)
        sb.append(",\"message\":").append(if (message == null) "null" else MiniJson.quote(message))
        sb.append('}')
        return sb.toString()
    }

    companion object {
        fun failure(message: String): RemoteStatusSnapshot = RemoteStatusSnapshot(
            state = "Unknown",
            locked = false,
            source = "",
            rssi = null,
            keepAliveSeconds = 0,
            ok = false,
            message = message,
        )
    }
}

/**
 * 双向 HMAC-SHA256 认证的 PC 远程控制客户端，与 PC 端 BtProximity.Protocol.RemoteControlHost 完全兼容：
 *   1. 连接 (pcIp, 47822)，读取服务端下发的 57B 首帧: challenge(25) | serverMac(32)
 *      先常量时间校验 serverMac == HMAC("BTP1-SRV" | pcId(16) | challenge(25))，防止伪造服务端诱导签名；
 *   2. 发送 33B 指令帧: cmd(1) | HMAC-SHA256(key, "BTP1-CMD" | cmd(1) | pcId(16) | challenge(25))；
 *   3. 读取 4B BE 长度 (1..4096) | jsonBytes | respMac(32)，常量时间校验
 *      respMac == HMAC("BTP1-SRVR" | pcId(16) | challenge(25) | cmd(1) | jsonLen(4 BE) | jsonBytes) 后才解析信任 JSON。
 * 绝不在日志中输出密钥。
 */
object PcControlClient {
    const val DEFAULT_PORT = 47822
    const val DEFAULT_TIMEOUT_MS = 3000
    const val MAC_LEN = 32
    const val SERVER_HELLO_LEN = BtpProtocol.CHALLENGE_LEN + MAC_LEN // 57
    const val REQUEST_LEN = 1 + MAC_LEN                              // 33
    const val LENGTH_PREFIX_LEN = 4
    const val MAX_RESPONSE_BYTES = 4096

    val SRV_LABEL: ByteArray = "BTP1-SRV".toByteArray(Charsets.US_ASCII)
    val CMD_LABEL: ByteArray = "BTP1-CMD".toByteArray(Charsets.US_ASCII)
    val SRVR_LABEL: ByteArray = "BTP1-SRVR".toByteArray(Charsets.US_ASCII)

    interface HandshakeAuth {
        fun verifyServerChallenge(challenge: ByteArray, serverMac: ByteArray): Boolean
        fun signCommand(cmd: Byte, challenge: ByteArray): ByteArray?
        fun verifyServerResponse(challenge: ByteArray, cmd: Byte, jsonBytes: ByteArray, respMac: ByteArray): Boolean
    }

    /** 构造 Step 1 服务端身份 MAC 输入："BTP1-SRV"(8) | pcId(16) | challenge(25) = 49B。 */
    fun buildServerChallengeMacInput(pcId: ByteArray, challenge: ByteArray): ByteArray {
        require(pcId.size == 16) { "pcId must be 16 bytes" }
        require(challenge.size == BtpProtocol.CHALLENGE_LEN) { "challenge must be 25 bytes" }
        val out = ByteArray(SRV_LABEL.size + 16 + BtpProtocol.CHALLENGE_LEN)
        SRV_LABEL.copyInto(out, 0)
        pcId.copyInto(out, SRV_LABEL.size)
        challenge.copyInto(out, SRV_LABEL.size + 16)
        return out
    }

    /** 构造 Step 2 客户端指令 MAC 输入："BTP1-CMD"(8) | cmd(1) | pcId(16) | challenge(25) = 50B。 */
    fun buildCommandMacInput(cmd: Byte, pcId: ByteArray, challenge: ByteArray): ByteArray {
        require(pcId.size == 16) { "pcId must be 16 bytes" }
        require(challenge.size == BtpProtocol.CHALLENGE_LEN) { "challenge must be 25 bytes" }
        val out = ByteArray(CMD_LABEL.size + 1 + 16 + BtpProtocol.CHALLENGE_LEN)
        CMD_LABEL.copyInto(out, 0)
        out[CMD_LABEL.size] = cmd
        pcId.copyInto(out, CMD_LABEL.size + 1)
        challenge.copyInto(out, CMD_LABEL.size + 1 + 16)
        return out
    }

    /** 构造 Step 3 服务端响应 MAC 输入："BTP1-SRVR"(9) | pcId(16) | challenge(25) | cmd(1) | jsonLen(4 BE) | jsonBytes。 */
    fun buildServerResponseMacInput(
        pcId: ByteArray,
        challenge: ByteArray,
        cmd: Byte,
        jsonBytes: ByteArray,
    ): ByteArray {
        require(pcId.size == 16) { "pcId must be 16 bytes" }
        require(challenge.size == BtpProtocol.CHALLENGE_LEN) { "challenge must be 25 bytes" }
        require(jsonBytes.size in 1..MAX_RESPONSE_BYTES) { "invalid jsonBytes size" }
        val headerLen = SRVR_LABEL.size + 16 + BtpProtocol.CHALLENGE_LEN + 1 + LENGTH_PREFIX_LEN
        val out = ByteArray(headerLen + jsonBytes.size)
        var off = 0
        SRVR_LABEL.copyInto(out, off); off += SRVR_LABEL.size
        pcId.copyInto(out, off); off += 16
        challenge.copyInto(out, off); off += BtpProtocol.CHALLENGE_LEN
        out[off++] = cmd
        val len = jsonBytes.size
        out[off++] = ((len ushr 24) and 0xFF).toByte()
        out[off++] = ((len ushr 16) and 0xFF).toByte()
        out[off++] = ((len ushr 8) and 0xFF).toByte()
        out[off++] = (len and 0xFF).toByte()
        jsonBytes.copyInto(out, off)
        return out
    }

    /** 构造 33B 远程指令请求帧：cmd(1) | mac(32)。 */
    fun buildCommandRequest(cmd: Byte, mac: ByteArray): ByteArray {
        require(mac.size == MAC_LEN) { "mac must be 32 bytes" }
        val req = ByteArray(REQUEST_LEN)
        req[0] = cmd
        mac.copyInto(req, 1)
        return req
    }

    /** 基于纯 Kotlin HMAC 回调构造双向认证器（供 JVM 单测使用）。 */
    fun hmacAuth(pcId: ByteArray, hmac: (ByteArray) -> ByteArray?): HandshakeAuth {
        val idCopy = pcId.copyOf()
        return object : HandshakeAuth {
            override fun verifyServerChallenge(challenge: ByteArray, serverMac: ByteArray): Boolean {
                if (serverMac.size != MAC_LEN || challenge.size != BtpProtocol.CHALLENGE_LEN || idCopy.size != 16) return false
                val expected = hmac(buildServerChallengeMacInput(idCopy, challenge)) ?: return false
                return expected.size == MAC_LEN && MessageDigest.isEqual(expected, serverMac)
            }

            override fun signCommand(cmd: Byte, challenge: ByteArray): ByteArray? {
                if (challenge.size != BtpProtocol.CHALLENGE_LEN || idCopy.size != 16) return null
                return hmac(buildCommandMacInput(cmd, idCopy, challenge))
            }

            override fun verifyServerResponse(
                challenge: ByteArray,
                cmd: Byte,
                jsonBytes: ByteArray,
                respMac: ByteArray,
            ): Boolean {
                if (respMac.size != MAC_LEN || challenge.size != BtpProtocol.CHALLENGE_LEN || idCopy.size != 16) return false
                val expected = hmac(buildServerResponseMacInput(idCopy, challenge, cmd, jsonBytes)) ?: return false
                return expected.size == MAC_LEN && MessageDigest.isEqual(expected, respMac)
            }
        }
    }

    fun parseSnapshot(json: String): RemoteStatusSnapshot? {
        val map = MiniJson.parseObject(json) ?: return null
        val state = (map["state"] as? String) ?: "Unknown"
        val locked = (map["locked"] as? Boolean) ?: false
        val source = (map["source"] as? String) ?: ""
        val rssi = when (val r = map["rssi"]) {
            is Number -> r.toInt()
            else -> null
        }
        val keepAliveSeconds = when (val k = map["keepaliveseconds"]) {
            is Number -> k.toInt()
            else -> 0
        }
        val ok = (map["ok"] as? Boolean) ?: false
        val lowBatteryPaused = (map["lowbatterypaused"] as? Boolean) ?: false
        val message = map["message"] as? String
        return RemoteStatusSnapshot(
            state = state,
            locked = locked,
            source = source,
            rssi = rssi,
            keepAliveSeconds = keepAliveSeconds,
            ok = ok,
            message = message,
            lowBatteryPaused = lowBatteryPaused,
        )
    }

    /** Android 运行时入口：直接使用 KeyVault (Android Keystore TEE) 完成双向 HMAC 认证。 */
    fun execute(
        context: Context,
        host: String,
        command: RemoteCommand,
        port: Int = DEFAULT_PORT,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
        allowBle: Boolean = true,
        approval: UnlockApproval? = null,
    ): RemoteStatusSnapshot {
        val appCtx = context.applicationContext
        val binding = approval?.binding ?: KeyVault.captureBindingSnapshot(appCtx)
            ?: return RemoteStatusSnapshot.failure("请先配对电脑")
        return executeWithBinding(appCtx, binding, host, command, port, timeoutMs, allowBle, approval, pcName = null)
    }

    /** 向指定的已保存电脑发送远程控制指令（用于多电脑同时锁屏/解锁/状态同步）。 */
    fun executeForPc(
        context: Context,
        profile: KeyVault.SavedPcProfile,
        command: RemoteCommand,
        port: Int = DEFAULT_PORT,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
        allowBle: Boolean = false,
        approval: UnlockApproval? = null,
    ): RemoteStatusSnapshot {
        val appCtx = context.applicationContext
        val binding = KeyVault.captureBindingSnapshotForPc(appCtx, profile)
            ?: return RemoteStatusSnapshot.failure("${profile.name} 密钥缺失，请重新配对")
        return executeWithBinding(
            appCtx = appCtx,
            binding = binding,
            host = binding.host,
            command = command,
            port = port,
            timeoutMs = timeoutMs,
            allowBle = allowBle,
            approval = approval,
            pcName = profile.name,
        )
    }

    private fun executeWithBinding(
        appCtx: Context,
        binding: KeyVault.BindingSnapshot,
        host: String,
        command: RemoteCommand,
        port: Int,
        timeoutMs: Int,
        allowBle: Boolean,
        approval: UnlockApproval?,
        pcName: String?,
    ): RemoteStatusSnapshot {
        fun allowed(): Boolean {
            if (!KeyVault.isBindingCurrent(appCtx, binding)) return false
            if (command != RemoteCommand.UNLOCK_ONCE) return true
            val km = appCtx.getSystemService(android.app.KeyguardManager::class.java)
            return approval != null && android.os.SystemClock.elapsedRealtime() < approval.deadline &&
                km != null && km.isDeviceSecure && !km.isDeviceLocked && !km.isKeyguardLocked
        }
        if (!allowed()) return RemoteStatusSnapshot.failure("身份验证已失效，请重新验证")
        val auth = object : HandshakeAuth {
            override fun verifyServerChallenge(challenge: ByteArray, serverMac: ByteArray): Boolean =
                KeyVault.verifyServerChallengeForPc(appCtx, binding.pcId, challenge, serverMac)

            override fun signCommand(cmd: Byte, challenge: ByteArray): ByteArray? =
                synchronized(KeyVault) {
                    if (allowed()) KeyVault.signRemoteCommandForPc(appCtx, binding.pcId, cmd, challenge) else null
                }

            override fun verifyServerResponse(
                challenge: ByteArray,
                cmd: Byte,
                jsonBytes: ByteArray,
                respMac: ByteArray,
            ): Boolean = KeyVault.verifyServerResponseForPc(appCtx, binding.pcId, challenge, cmd, jsonBytes, respMac)
        }
        val caps = TransportCapabilityDetector.detect(appCtx)
        val directHost = DirectWifi.host(appCtx)
        val outcome = TransportChain.executeWithFallback(TransportChain.orderedTiers) { tier ->
            when (tier) {
                TransportTier.BLUETOOTH_6 -> {
                    if (!caps.bluetooth6Supported) null
                    else null // 蓝牙 6.0 通用遥控通道暂未建立时自动回退下一级
                }
                TransportTier.WIFI_AWARE_NAN -> {
                    if (!caps.wifiAwareSupported) null
                    else null // Windows 暂不提供 NAN 会话时自动回退下一级
                }
                TransportTier.WIFI_DIRECT -> {
                    val dh = directHost?.takeIf { it.isNotBlank() } ?: return@executeWithFallback null
                    var connected = false
                    val res = execute(
                        host = dh,
                        port = port,
                        command = command,
                        auth = auth,
                        timeoutMs = timeoutMs,
                        onConnected = { connected = true },
                    )
                    if (res.ok) {
                        ProximityService.updatePcLockState(res.locked)
                        TransportAttempt(true, tier, res.copy(transport = tier.label))
                    } else {
                        // Never retry a possibly dispatched command or an authentication rejection.
                        TransportAttempt(false, tier, res.withTarget(dh, port), stopFallback = connected)
                    }
                }
                TransportTier.LAN -> {
                    val explicitLan = host.trim().takeIf { it.isNotEmpty() && it != directHost }
                    val lanHost = explicitLan
                        ?: KeyVault.resolveLanPcIp(appCtx)?.takeIf { it.isNotBlank() }
                        ?: KeyVault.discoverPcIpThrottled(appCtx).orEmpty()
                    if (lanHost.isBlank()) {
                        return@executeWithFallback TransportAttempt(false, tier, RemoteStatusSnapshot.failure("未配置局域网电脑 IP"))
                    }
                    var connected = false
                    val first = execute(
                        host = lanHost,
                        port = port,
                        command = command,
                        auth = auth,
                        timeoutMs = timeoutMs,
                        onConnected = { connected = true },
                    )
                    if (first.ok) {
                        ProximityService.updatePcLockState(first.locked)
                        return@executeWithFallback TransportAttempt(true, tier, first.copy(transport = tier.label))
                    }
                    if (!connected && appCtx.manualPcIp == null && command == RemoteCommand.STATUS &&
                        first.message != null &&
                        (first.message.contains("超时") || first.message.contains("连接") || first.message.contains("未配置"))
                    ) {
                        val discovered = KeyVault.discoverPcIpThrottled(appCtx)
                        if (!discovered.isNullOrBlank() && discovered != lanHost && discovered != directHost) {
                            var retryConnected = false
                            val retried = execute(
                                host = discovered,
                                port = port,
                                command = command,
                                auth = auth,
                                timeoutMs = timeoutMs,
                                onConnected = { retryConnected = true },
                            )
                            if (retried.ok) {
                                ProximityService.updatePcLockState(retried.locked)
                                return@executeWithFallback TransportAttempt(true, tier, retried.copy(transport = tier.label))
                            }
                            return@executeWithFallback TransportAttempt(
                                false,
                                tier,
                                retried.withTarget(discovered, port),
                                stopFallback = retryConnected,
                            )
                        }
                    }
                    TransportAttempt(false, tier, first.withTarget(lanHost, port), stopFallback = connected)
                }
                TransportTier.BLE -> {
                    if (!allowBle || !allowed()) return@executeWithFallback null
                    val ble = BleRemote.execute(appCtx, command, auth, ::allowed)
                    if (ble.ok) {
                        ProximityService.updatePcLockState(ble.locked)
                        TransportAttempt(true, tier, ble.copy(transport = tier.label))
                    } else {
                        TransportAttempt(false, tier, ble)
                    }
                }
            }
        }
        return outcome?.value ?: RemoteStatusSnapshot.failure("所有传输通道均不可用")
    }

    private fun RemoteStatusSnapshot.withTarget(host: String, port: Int): RemoteStatusSnapshot =
        if (ok || host.isBlank()) this else copy(message = "${message ?: "遥控失败"}（目标 $host:$port）")

    /** 纯 Kotlin 双向认证协议执行核心（支持 JVM 单测注入 auth）。 */
    fun execute(
        host: String,
        port: Int = DEFAULT_PORT,
        command: RemoteCommand,
        auth: HandshakeAuth,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
        onConnected: () -> Unit = {},
    ): RemoteStatusSnapshot {
        val cleanHost = host.trim()
        if (cleanHost.isEmpty()) return RemoteStatusSnapshot.failure("未配置电脑 IP")
        if (port !in 1..65535) return RemoteStatusSnapshot.failure("无效端口: $port")
        if (timeoutMs < 100) return RemoteStatusSnapshot.failure("无效超时: $timeoutMs")

        val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs.toLong())
        return try {
            Socket().use { sock ->
                sock.tcpNoDelay = true
                val connectMs = remainingTimeoutMs(deadlineNanos, timeoutMs)
                DirectWifi.bind(sock, cleanHost)
                sock.connect(InetSocketAddress(cleanHost, port), connectMs)
                onConnected()

                val input = sock.getInputStream()
                val out = sock.getOutputStream()

                // 1. 读取 PC 下发的 57B 首帧: challenge(25) | serverMac(32)
                val hello = ByteArray(SERVER_HELLO_LEN)
                readExactly(sock, input, hello, deadlineNanos, timeoutMs)
                val challenge = hello.copyOfRange(0, BtpProtocol.CHALLENGE_LEN)
                val serverMac = hello.copyOfRange(BtpProtocol.CHALLENGE_LEN, SERVER_HELLO_LEN)
                if (challenge[0] != BtpProtocol.VERSION) {
                    return RemoteStatusSnapshot.failure("不支持的挑战版本: ${challenge[0].toInt() and 0xFF}")
                }
                // 必须在签名发送指令之前先验证服务端身份，阻断伪造服务端诱导签名
                if (!auth.verifyServerChallenge(challenge, serverMac)) {
                    return RemoteStatusSnapshot.failure("电脑身份认证失败（服务端签名无效）")
                }

                // 2. 用 Keystore HMAC-SHA256 计算 32B cmdMac 并发送 33B 指令帧
                val cmdMac = auth.signCommand(command.code, challenge)
                    ?: return RemoteStatusSnapshot.failure("签名失败（请确认手机已与电脑配对）")
                if (cmdMac.size != MAC_LEN) {
                    return RemoteStatusSnapshot.failure("签名长度无效")
                }
                val req = buildCommandRequest(command.code, cmdMac)
                if (System.nanoTime() >= deadlineNanos) {
                    return RemoteStatusSnapshot.failure("远程指令超时")
                }
                out.write(req)
                out.flush()

                // 3. 读取 4B BE 长度前缀 + UTF-8 JSON + 32B respMac，校验通过后才信任状态 JSON
                val lenBuf = ByteArray(LENGTH_PREFIX_LEN)
                readExactly(sock, input, lenBuf, deadlineNanos, timeoutMs)
                val jsonLen = ((lenBuf[0].toLong() and 0xFFL) shl 24) or
                    ((lenBuf[1].toLong() and 0xFFL) shl 16) or
                    ((lenBuf[2].toLong() and 0xFFL) shl 8) or
                    (lenBuf[3].toLong() and 0xFFL)
                if (jsonLen !in 1L..MAX_RESPONSE_BYTES.toLong()) {
                    return RemoteStatusSnapshot.failure("响应长度非法: $jsonLen")
                }

                val jsonBuf = ByteArray(jsonLen.toInt())
                readExactly(sock, input, jsonBuf, deadlineNanos, timeoutMs)
                val respMac = ByteArray(MAC_LEN)
                readExactly(sock, input, respMac, deadlineNanos, timeoutMs)

                if (!auth.verifyServerResponse(challenge, command.code, jsonBuf, respMac)) {
                    return RemoteStatusSnapshot.failure("电脑响应验签失败（响应可能被篡改）")
                }

                val jsonText = jsonBuf.toString(Charsets.UTF_8)
                parseSnapshot(jsonText) ?: RemoteStatusSnapshot.failure("无法解析电脑返回状态")
            }
        } catch (_: SocketTimeoutException) {
            RemoteStatusSnapshot.failure("连接电脑超时（请确认电脑在线且端口 $port 可达）")
        } catch (_: EOFException) {
            RemoteStatusSnapshot.failure("电脑拒绝或提前断开了连接（请检查密钥配对）")
        } catch (e: Exception) {
            RemoteStatusSnapshot.failure("通信失败: ${e.javaClass.simpleName}: ${e.message ?: "未知错误"}")
        }
    }

    private fun remainingTimeoutMs(deadlineNanos: Long, maxTimeoutMs: Int): Int {
        val remNanos = deadlineNanos - System.nanoTime()
        if (remNanos <= 0L) throw SocketTimeoutException("操作整体超时")
        return ((remNanos + 999_999L) / 1_000_000L)
            .coerceIn(1L, maxTimeoutMs.toLong())
            .toInt()
    }

    private fun readExactly(sock: Socket, input: InputStream, buf: ByteArray, deadlineNanos: Long, maxTimeoutMs: Int) {
        var offset = 0
        while (offset < buf.size) {
            sock.soTimeout = remainingTimeoutMs(deadlineNanos, maxTimeoutMs)
            val n = input.read(buf, offset, buf.size - offset)
            if (n <= 0) throw EOFException("连接提前断开")
            offset += n
        }
    }
}

/** 极简纯 Kotlin JSON 解析与转义工具（无 Android org.json 依赖，便于 JVM 单测）。 */
internal object MiniJson {
    fun quote(value: String): String {
        val sb = StringBuilder(value.length + 2)
        sb.append('"')
        for (ch in value) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append("\\u%04x".format(Locale.ROOT, ch.code))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
        return sb.toString()
    }

    fun parseObject(json: String): Map<String, Any?>? {
        val p = Parser(json)
        p.skipWs()
        val obj = p.readObject() ?: return null
        p.skipWs()
        return if (p.isEof()) obj else null
    }

    private class Parser(private val s: String) {
        private var pos = 0

        fun isEof(): Boolean = pos >= s.length

        fun skipWs() {
            while (pos < s.length && s[pos].isWhitespace()) pos++
        }

        fun readObject(depth: Int = 0): Map<String, Any?>? {
            if (depth > 8 || pos >= s.length || s[pos] != '{') return null
            pos++
            val result = LinkedHashMap<String, Any?>()
            skipWs()
            if (pos < s.length && s[pos] == '}') {
                pos++
                return result
            }
            while (pos < s.length) {
                skipWs()
                val key = readString() ?: return null
                skipWs()
                if (pos >= s.length || s[pos] != ':') return null
                pos++
                skipWs()
                val value = readValue(depth + 1)
                if (value === INVALID) return null
                result[key.lowercase(Locale.ROOT)] = value
                skipWs()
                if (pos >= s.length) return null
                when (s[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return result
                    }
                    else -> return null
                }
            }
            return null
        }

        private fun readArray(depth: Int): List<Any?>? {
            if (depth > 8 || pos >= s.length || s[pos] != '[') return null
            pos++
            val list = ArrayList<Any?>()
            skipWs()
            if (pos < s.length && s[pos] == ']') {
                pos++
                return list
            }
            while (pos < s.length) {
                skipWs()
                val v = readValue(depth + 1)
                if (v === INVALID) return null
                list.add(v)
                skipWs()
                if (pos >= s.length) return null
                when (s[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> return null
                }
            }
            return null
        }

        private fun readValue(depth: Int): Any? {
            if (pos >= s.length) return INVALID
            return when (val c = s[pos]) {
                '"' -> readString() ?: INVALID
                '{' -> readObject(depth) ?: INVALID
                '[' -> readArray(depth) ?: INVALID
                't' -> if (s.startsWith("true", pos)) { pos += 4; true } else INVALID
                'f' -> if (s.startsWith("false", pos)) { pos += 5; false } else INVALID
                'n' -> if (s.startsWith("null", pos)) { pos += 4; null } else INVALID
                '-', in '0'..'9' -> readNumber() ?: INVALID
                else -> INVALID
            }
        }

        private fun readString(): String? {
            if (pos >= s.length || s[pos] != '"') return null
            pos++
            val sb = StringBuilder()
            while (pos < s.length) {
                val ch = s[pos++]
                when (ch) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= s.length) return null
                        when (val esc = s[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > s.length) return null
                                val code = s.substring(pos, pos + 4).toIntOrNull(16) ?: return null
                                sb.append(code.toChar())
                                pos += 4
                            }
                            else -> return null
                        }
                    }
                    else -> {
                        if (ch.code < 0x20) return null
                        sb.append(ch)
                    }
                }
            }
            return null
        }

        private fun readNumber(): Number? {
            val start = pos
            if (pos < s.length && s[pos] == '-') pos++
            var digits = 0
            while (pos < s.length && s[pos] in '0'..'9') {
                pos++
                digits++
            }
            if (digits == 0) return null
            var isFloat = false
            if (pos < s.length && s[pos] == '.') {
                isFloat = true
                pos++
                var frac = 0
                while (pos < s.length && s[pos] in '0'..'9') {
                    pos++
                    frac++
                }
                if (frac == 0) return null
            }
            if (pos < s.length && (s[pos] == 'e' || s[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < s.length && (s[pos] == '+' || s[pos] == '-')) pos++
                var exp = 0
                while (pos < s.length && s[pos] in '0'..'9') {
                    pos++
                    exp++
                }
                if (exp == 0) return null
            }
            val token = s.substring(start, pos)
            return if (isFloat) token.toDoubleOrNull() else token.toLongOrNull()
        }

        companion object {
            private val INVALID = Any()
        }
    }
}
