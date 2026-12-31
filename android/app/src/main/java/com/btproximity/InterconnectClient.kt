package com.btproximity

import android.content.Context
import com.btproximity.KeyVault.manualPcIp
import android.net.Uri
import org.json.JSONArray
import org.json.JSONObject
import java.io.EOFException
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class PcInboxItem(
    val seq: Long,
    val kind: String,
    val url: String?,
    val fileId: String?,
    val fileName: String?,
    val fileSize: Long,
)

data class InterconnectResult(
    val ok: Boolean,
    val status: Byte = 0,
    val jsonMeta: String? = null,
    val binaryPayload: ByteArray? = null,
    val message: String? = null,
)

object InterconnectClient {
    const val DEFAULT_PORT = 47824
    const val DEFAULT_TIMEOUT_MS = 15000
    const val MAC_LEN = 32
    const val IV_LEN = 12
    const val TAG_LEN = 16
    const val SERVER_HELLO_LEN = BtpProtocol.CHALLENGE_LEN + MAC_LEN // 57
    const val MAX_PAYLOAD_BYTES = 32 * 1024 * 1024
    const val STREAM_CHUNK_BYTES = 1024 * 1024
    const val STREAM_THRESHOLD_BYTES = 2 * 1024 * 1024
    const val MAX_STREAM_FILE_BYTES = 2L * 1024 * 1024 * 1024

    const val OP_SEND_FILE: Byte = 1
    const val OP_PUSH_NOTIFICATION: Byte = 2
    const val OP_MEDIA_CONTROL: Byte = 3
    const val OP_OPEN_URL: Byte = 4
    const val OP_POLL_PC_INBOX: Byte = 5
    const val OP_DOWNLOAD_PC_FILE: Byte = 6
    const val OP_CHECK_APP_UPDATE: Byte = 7
    const val OP_DOWNLOAD_APP_UPDATE: Byte = 8
    const val OP_MIRROR_STREAM: Byte = 9
    const val OP_REQUEST_WIFI_DIRECT: Byte = 20
    const val OP_SEND_FILE_START: Byte = 10
    const val OP_SEND_FILE_CHUNK: Byte = 11
    const val OP_SEND_FILE_FINISH: Byte = 12
    const val OP_CALL_STATE: Byte = 13
    const val OP_FIND_PC: Byte = 14
    const val OP_DEVICE_STATUS: Byte = 15
    const val OP_ACK_PC_FILE_SAVED: Byte = 18
    const val OP_CLIPBOARD_IMAGE: Byte = 16
    const val OP_REMOTE_INPUT: Byte = 17
    const val OP_PHONE_UNBOUND: Byte = 19

    const val STATUS_OK: Byte = 0
    const val STATUS_NO_DATA: Byte = 1

    fun notifyPcBeforeUnbinding(context: Context, binding: KeyVault.BindingSnapshot): Boolean {
        if (!KeyVault.isBindingCurrent(context, binding)) return false
        val discovered = KeyVault.discoverPcIpThrottledForBinding(context, binding, minIntervalMs = 0)
        val candidates = linkedSetOf<String>()
        if (!binding.savedProfileOnly) DirectWifi.host(context)?.let(candidates::add)
        discovered?.let(candidates::add)
        if (!binding.savedProfileOnly) KeyVault.resolveLanPcIp(context)?.let(candidates::add)
        binding.host.takeIf { it.isNotBlank() }?.let(candidates::add)
        val meta = JSONObject(phoneMeta(context))
            .put("eventId", java.util.UUID.randomUUID().toString()).toString()
        for (host in candidates) {
            if (!KeyVault.isBindingCurrent(context, binding)) return false
            val result = execute(
                context, host, OP_PHONE_UNBOUND, meta, null,
                timeoutMs = 2000, binding = binding, retryDiscovery = false, allowDirectFallback = false,
            )
            // Every attempt is authenticated to the same PC and uses the same event ID.
            if (result.ok && result.status == STATUS_OK) return true
        }
        return false
    }

    const val MEDIA_PLAY_PAUSE: Byte = 1
    const val MEDIA_NEXT: Byte = 2
    const val MEDIA_PREVIOUS: Byte = 3
    const val MEDIA_VOL_UP: Byte = 4
    const val MEDIA_VOL_DOWN: Byte = 5
    const val MEDIA_VOL_MUTE: Byte = 6

    private val SERVER_LABEL = "BTP1-XCON-SRV".toByteArray(Charsets.US_ASCII)
    private val ENC_LABEL = "BTP1-XCON-ENC".toByteArray(Charsets.US_ASCII)
    private val REQ_MAC_LABEL = "BTP1-XCON-MAC".toByteArray(Charsets.US_ASCII)
    private val RSP_MAC_LABEL = "BTP1-XCON-RSP".toByteArray(Charsets.US_ASCII)
    private val UDP_ENC_LABEL = "BTP1-UDP-ENC".toByteArray(Charsets.US_ASCII)
    private val UDP_MAGIC = "BTPU".toByteArray(Charsets.US_ASCII)
    private val rng = SecureRandom()
    private val udpLock = Any()
    private var udpSocket: java.net.DatagramSocket? = null
    private var cachedUdpEpoch: Long = -1L
    private var cachedUdpPcId: ByteArray? = null
    private var cachedUdpKey: ByteArray? = null
    private var cachedUdpHost: String? = null
    private var cachedUdpAddr: java.net.InetAddress? = null

    fun buildServerChallengeMacInput(pcId: ByteArray, challenge: ByteArray): ByteArray =
        ByteArray(SERVER_LABEL.size + pcId.size + challenge.size).apply {
            System.arraycopy(SERVER_LABEL, 0, this, 0, SERVER_LABEL.size)
            System.arraycopy(pcId, 0, this, SERVER_LABEL.size, pcId.size)
            System.arraycopy(challenge, 0, this, SERVER_LABEL.size + pcId.size, challenge.size)
        }

    fun buildSessionKeyInput(pcId: ByteArray, challenge: ByteArray): ByteArray =
        ByteArray(ENC_LABEL.size + pcId.size + challenge.size).apply {
            System.arraycopy(ENC_LABEL, 0, this, 0, ENC_LABEL.size)
            System.arraycopy(pcId, 0, this, ENC_LABEL.size, pcId.size)
            System.arraycopy(challenge, 0, this, ENC_LABEL.size + pcId.size, challenge.size)
        }

    fun buildFrameMacInput(
        label: ByteArray,
        pcId: ByteArray,
        challenge: ByteArray,
        code: Byte,
        iv: ByteArray,
        cipherAndTag: ByteArray,
    ): ByteArray {
        val buf = ByteBuffer.allocate(
            label.size + pcId.size + challenge.size + 1 + iv.size + 4 + cipherAndTag.size
        ).order(ByteOrder.BIG_ENDIAN)
        buf.put(label)
        buf.put(pcId)
        buf.put(challenge)
        buf.put(code)
        buf.put(iv)
        buf.putInt(cipherAndTag.size)
        buf.put(cipherAndTag)
        return buf.array()
    }

    fun buildRequestMacInput(
        pcId: ByteArray, challenge: ByteArray, op: Byte, iv: ByteArray, cipherAndTag: ByteArray
    ): ByteArray = buildFrameMacInput(REQ_MAC_LABEL, pcId, challenge, op, iv, cipherAndTag)

    fun buildResponseMacInput(
        pcId: ByteArray, challenge: ByteArray, status: Byte, iv: ByteArray, cipherAndTag: ByteArray
    ): ByteArray = buildFrameMacInput(RSP_MAC_LABEL, pcId, challenge, status, iv, cipherAndTag)

    fun execute(
        context: Context,
        host: String,
        op: Byte,
        jsonMeta: String? = null,
        binaryPayload: ByteArray? = null,
        port: Int = DEFAULT_PORT,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
        binding: KeyVault.BindingSnapshot? = null,
        retryDiscovery: Boolean = true,
        allowDirectFallback: Boolean = true,
        shouldSend: () -> Boolean = { true },
    ): InterconnectResult {
        val snap = binding ?: KeyVault.captureBindingSnapshot(context, host)
            ?: return InterconnectResult(ok = false, message = "尚未配对")
        if (!KeyVault.isBindingCurrent(context, snap)) {
            return InterconnectResult(ok = false, message = "配对状态已变更")
        }
        val directHost = DirectWifi.host(context)
        val initialHost = host.trim().ifEmpty { snap.host }.ifEmpty {
            KeyVault.discoverPcIpThrottledForBinding(context, snap).orEmpty()
        }
        val first = executeOnce(context, initialHost, op, jsonMeta, binaryPayload, port, timeoutMs, snap, shouldSend)
        if (!KeyVault.isBindingCurrent(context, snap)) {
            return InterconnectResult(ok = false, message = "配对状态已变更")
        }
        if (allowDirectFallback && !first.ok && directHost != null && initialHost == directHost) {
            val lanHost = KeyVault.resolveLanPcIp(context)
            if (!lanHost.isNullOrBlank() && lanHost != initialHost) {
                val lanResult = executeOnce(context, lanHost, op, jsonMeta, binaryPayload, port, timeoutMs, snap)
                if (!KeyVault.isBindingCurrent(context, snap)) {
                    return InterconnectResult(ok = false, message = "配对状态已变更")
                }
                if (lanResult.ok) return lanResult
            }
        }
        if (retryDiscovery && context.manualPcIp == null && !first.ok && first.message != null &&
            (first.message.contains("超时") || first.message.contains("失败") || first.message.contains("未发现"))
        ) {
            val discovered = KeyVault.discoverPcIpThrottledForBinding(context, snap)
            if (!discovered.isNullOrBlank() && discovered != initialHost && KeyVault.isBindingCurrent(context, snap)) {
                val retried = executeOnce(context, discovered, op, jsonMeta, binaryPayload, port, timeoutMs, snap)
                if (!KeyVault.isBindingCurrent(context, snap)) {
                    return InterconnectResult(ok = false, message = "配对状态已变更")
                }
                return retried
            }
        }
        return first
    }

    private fun executeOnce(
        context: Context,
        host: String,
        op: Byte,
        jsonMeta: String? = null,
        binaryPayload: ByteArray? = null,
        port: Int = DEFAULT_PORT,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
        binding: KeyVault.BindingSnapshot? = null,
        shouldSend: () -> Boolean = { true },
    ): InterconnectResult {
        val trimmed = host.trim()
        if (trimmed.isEmpty()) return InterconnectResult(ok = false, message = "未发现电脑 IP")
        if (binding != null) {
            if (!KeyVault.isBindingCurrent(context, binding)) return InterconnectResult(ok = false, message = "配对状态已变更")
        } else if (!KeyVault.isPaired(context)) {
            return InterconnectResult(ok = false, message = "尚未配对")
        }

        var sessionKey: ByteArray? = null
        return try {
            Socket().use { socket ->
                socket.tcpNoDelay = true
                socket.soTimeout = timeoutMs
                DirectWifi.bind(socket, trimmed)
                socket.connect(InetSocketAddress(trimmed, port), 3500)
                val input = socket.getInputStream()
                val output = socket.getOutputStream()

                val hello = readExact(input, SERVER_HELLO_LEN)
                val challenge = hello.copyOfRange(0, BtpProtocol.CHALLENGE_LEN)
                val serverMac = hello.copyOfRange(BtpProtocol.CHALLENGE_LEN, SERVER_HELLO_LEN)
                if (!KeyVault.verifyInterconnectServerChallenge(context, challenge, serverMac, binding)) {
                    return InterconnectResult(ok = false, message = "电脑端设备互联身份验证失败")
                }

                sessionKey = KeyVault.deriveInterconnectSessionKey(context, challenge, binding)
                    ?: return InterconnectResult(ok = false, message = "派生互联会话密钥失败")

                val iv = ByteArray(IV_LEN)
                var cipherAndTag = ByteArray(0)
                if (!jsonMeta.isNullOrEmpty() || (binaryPayload != null && binaryPayload.isNotEmpty())) {
                    val metaBytes = jsonMeta?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
                    val binLen = binaryPayload?.size ?: 0
                    val totalPlain = 4 + metaBytes.size + binLen
                    if (totalPlain > MAX_PAYLOAD_BYTES) {
                        return InterconnectResult(ok = false, message = "文件过大（超过 32MB 上限）")
                    }
                    val plain = ByteArray(totalPlain)
                    ByteBuffer.wrap(plain).order(ByteOrder.BIG_ENDIAN).putInt(metaBytes.size)
                    if (metaBytes.isNotEmpty()) System.arraycopy(metaBytes, 0, plain, 4, metaBytes.size)
                    if (binLen > 0) System.arraycopy(binaryPayload!!, 0, plain, 4 + metaBytes.size, binLen)

                    rng.nextBytes(iv)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, iv))
                    cipherAndTag = cipher.doFinal(plain)
                    plain.fill(0)
                }

                val reqMac = KeyVault.signInterconnectRequest(context, challenge, op, iv, cipherAndTag, binding)
                    ?: return InterconnectResult(ok = false, message = "签名互联请求失败")

                val reqBuf = ByteBuffer.allocate(1 + IV_LEN + 4 + cipherAndTag.size + MAC_LEN).order(ByteOrder.BIG_ENDIAN)
                reqBuf.put(op)
                reqBuf.put(iv)
                reqBuf.putInt(cipherAndTag.size)
                reqBuf.put(cipherAndTag)
                reqBuf.put(reqMac)
                if (!shouldSend()) return InterconnectResult(ok = false, message = "输入已过期")
                output.write(reqBuf.array())
                output.flush()

                val rspHdr = readExact(input, 1 + IV_LEN + 4)
                val rspBuf = ByteBuffer.wrap(rspHdr).order(ByteOrder.BIG_ENDIAN)
                val status = rspBuf.get()
                val rspIv = ByteArray(IV_LEN).also { rspBuf.get(it) }
                val rspCipherLen = rspBuf.getInt()
                if (rspCipherLen < 0 || rspCipherLen > MAX_PAYLOAD_BYTES + TAG_LEN) {
                    return InterconnectResult(ok = false, message = "电脑端返回非法长度")
                }

                val rspCipher = if (rspCipherLen > 0) readExact(input, rspCipherLen) else ByteArray(0)
                val rspMac = readExact(input, MAC_LEN)
                if (!KeyVault.verifyInterconnectResponse(context, challenge, status, rspIv, rspCipher, rspMac, binding)) {
                    return InterconnectResult(ok = false, message = "电脑端互联响应验签失败")
                }

                var outMeta: String? = null
                var outBin: ByteArray? = null
                if (status == STATUS_OK && rspCipher.size >= TAG_LEN + 4) {
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, rspIv))
                    val plain = cipher.doFinal(rspCipher)
                    try {
                        val metaLen = ByteBuffer.wrap(plain, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt()
                        if (metaLen < 0 || 4 + metaLen > plain.size) {
                            return InterconnectResult(ok = false, message = "响应元数据损坏")
                        }
                        if (metaLen > 0) outMeta = String(plain, 4, metaLen, Charsets.UTF_8)
                        val binLen = plain.size - 4 - metaLen
                        if (binLen > 0) outBin = plain.copyOfRange(4 + metaLen, plain.size)
                    } finally {
                        plain.fill(0)
                    }
                }

                InterconnectResult(
                    ok = status == STATUS_OK || status == STATUS_NO_DATA,
                    status = status,
                    jsonMeta = outMeta,
                    binaryPayload = outBin,
                    message = if (status == STATUS_OK || status == STATUS_NO_DATA) "成功" else "电脑端拒绝请求",
                )
            }
        } catch (_: SocketTimeoutException) {
            InterconnectResult(ok = false, message = "连接电脑设备互联超时（请确认桌面端 SynoConnect 已打开）")
        } catch (e: Exception) {
            InterconnectResult(ok = false, message = "设备互联失败: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            sessionKey?.fill(0)
        }
    }

    fun sendFile(context: Context, host: String, fileName: String, data: ByteArray): InterconnectResult {
        val meta = JSONObject().put("fileName", fileName).put("fileSize", data.size).toString()
        return execute(context, host, OP_SEND_FILE, meta, data, timeoutMs = 30000)
    }

    internal data class DownloadChunkMeta(
        val fileName: String,
        val fileSize: Long,
        val offset: Long,
        val eof: Boolean,
    )

    private fun jsonEscape(value: String): String = buildString(value.length + 8) {
        for (ch in value) {
            when (ch) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (ch.code < 0x20) append("\\u%04x".format(ch.code)) else append(ch)
            }
        }
    }

    internal fun buildSendFileStartJson(fileId: String, fileName: String, fileSize: Long): String =
        """{"fileId":"${jsonEscape(fileId)}","fileName":"${jsonEscape(fileName)}","fileSize":$fileSize}"""

    internal fun buildSendFileChunkJson(fileId: String, offset: Long): String =
        """{"fileId":"${jsonEscape(fileId)}","offset":$offset}"""

    internal fun buildSendFileFinishJson(fileId: String, sha256: String): String =
        """{"fileId":"${jsonEscape(fileId)}","sha256":"${jsonEscape(sha256)}"}"""

    internal fun buildDownloadFileChunkRequestJson(
        fileId: String,
        offset: Long? = null,
        maxBytes: Int? = null,
    ): String = buildString {
        append("""{"fileId":"${jsonEscape(fileId)}"""")
        if (offset != null) append(""","offset":$offset""")
        if (maxBytes != null) append(""","maxBytes":$maxBytes""")
        append('}')
    }

    private fun extractJsonStringField(json: String, key: String): String? {
        val m = Regex(""""${Regex.escape(key)}"\s*:\s*"((?:\\.|[^"\\])*)"""").find(json) ?: return null
        val raw = m.groupValues[1]
        return buildString(raw.length) {
            var i = 0
            while (i < raw.length) {
                val c = raw[i]
                if (c == '\\' && i + 1 < raw.length) {
                    val nxt = raw[i + 1]
                    when (nxt) {
                        '\\', '"', '/' -> { append(nxt); i += 2 }
                        'n' -> { append('\n'); i += 2 }
                        'r' -> { append('\r'); i += 2 }
                        't' -> { append('\t'); i += 2 }
                        'u' -> if (i + 5 < raw.length) {
                            val code = raw.substring(i + 2, i + 6).toIntOrNull(16)
                            if (code != null) { append(code.toChar()); i += 6 } else { append(c); i++ }
                        } else { append(c); i++ }
                        else -> { append(nxt); i += 2 }
                    }
                } else {
                    append(c)
                    i++
                }
            }
        }
    }

    private fun extractJsonLongField(json: String, key: String): Long? {
        val m = Regex(""""${Regex.escape(key)}"\s*:\s*(-?\d+)""").find(json) ?: return null
        return m.groupValues[1].toLongOrNull()
    }

    private fun extractJsonBoolField(json: String, key: String): Boolean? {
        val m = Regex(""""${Regex.escape(key)}"\s*:\s*(true|false)""").find(json) ?: return null
        return m.groupValues[1] == "true"
    }

    internal fun parseDownloadChunkMeta(jsonMeta: String?, receivedBytes: Int = 0): DownloadChunkMeta {
        if (jsonMeta.isNullOrBlank()) {
            return DownloadChunkMeta(fileName = "syno_file.bin", fileSize = 0L, offset = 0L, eof = true)
        }
        val fileName = extractJsonStringField(jsonMeta, "fileName")?.ifBlank { "syno_file.bin" } ?: "syno_file.bin"
        val fileSize = extractJsonLongField(jsonMeta, "fileSize") ?: 0L
        val offset = extractJsonLongField(jsonMeta, "offset") ?: 0L
        val explicitEof = extractJsonBoolField(jsonMeta, "eof")
        val eof = explicitEof ?: !(fileSize > 0L && offset + receivedBytes < fileSize)
        return DownloadChunkMeta(fileName = fileName, fileSize = fileSize, offset = offset, eof = eof)
    }

    internal fun generateStreamFileId(): String {
        val chars = "abcdefghijklmnopqrstuvwxyz0123456789"
        return buildString(10) {
            repeat(10) { append(chars[rng.nextInt(chars.length)]) }
        }
    }

    internal fun toHexLower(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    fun sendFileStream(
        context: Context,
        host: String,
        fileName: String,
        uri: Uri,
        totalSize: Long,
        onProgress: (Float) -> Unit = {},
    ): InterconnectResult {
        if (totalSize > MAX_STREAM_FILE_BYTES) {
            return InterconnectResult(ok = false, message = "$fileName 超过 2GB 上限")
        }
        val fileId = generateStreamFileId()
        val binding = KeyVault.captureBindingSnapshot(context, host)
            ?: return InterconnectResult(ok = false, message = "尚未配对")
        fun sendStep(op: Byte, meta: String, payload: ByteArray?, timeoutMs: Int): InterconnectResult {
            val result = execute(context, host, op, meta, payload, timeoutMs = timeoutMs, binding = binding)
            if (!result.ok && result.status == STATUS_OK &&
                KeyVault.isBindingCurrent(context, binding)
            ) {
                return execute(context, host, op, meta, payload, timeoutMs = timeoutMs, binding = binding)
            }
            return result
        }
        val startMeta = buildSendFileStartJson(fileId, fileName, totalSize.coerceAtLeast(0L))
        val startRes = sendStep(OP_SEND_FILE_START, startMeta, null, 15000)
        if (!startRes.ok || startRes.status != STATUS_OK) {
            return startRes
        }

        val input = try {
            context.contentResolver.openInputStream(uri)
        } catch (e: Exception) {
            return InterconnectResult(ok = false, message = "无法读取文件: ${e.message ?: e.javaClass.simpleName}")
        } ?: return InterconnectResult(ok = false, message = "无法读取文件: $fileName")

        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(STREAM_CHUNK_BYTES)
        var offset = 0L
        try {
            input.use { stream ->
                while (true) {
                    var chunkLen = 0
                    while (chunkLen < buf.size) {
                        val n = stream.read(buf, chunkLen, buf.size - chunkLen)
                        if (n < 0) break
                        chunkLen += n
                    }
                    if (chunkLen <= 0) break
                    if (offset + chunkLen > MAX_STREAM_FILE_BYTES) {
                        return InterconnectResult(ok = false, message = "$fileName 超过 2GB 上限")
                    }
                    digest.update(buf, 0, chunkLen)
                    val payload = if (chunkLen == buf.size) buf else buf.copyOf(chunkLen)
                    val chunkMeta = buildSendFileChunkJson(fileId, offset)
                    val chunkRes = sendStep(OP_SEND_FILE_CHUNK, chunkMeta, payload, 30000)
                    if (!chunkRes.ok || chunkRes.status != STATUS_OK) {
                        return chunkRes
                    }
                    offset += chunkLen
                    if (totalSize > 0L) {
                        onProgress((offset.toFloat() / totalSize.toFloat()).coerceIn(0f, 1f))
                    }
                }
            }
        } catch (e: Exception) {
            return InterconnectResult(ok = false, message = "读取或发送分片失败: ${e.message ?: e.javaClass.simpleName}")
        }

        onProgress(1f)
        val sha256 = toHexLower(digest.digest())
        val finishMeta = buildSendFileFinishJson(fileId, sha256)
        return sendStep(OP_SEND_FILE_FINISH, finishMeta, null, 30000)
    }

    fun pushNotification(
        context: Context,
        host: String,
        packageName: String,
        appName: String,
        title: String,
        text: String,
        timestampMs: Long,
        notifKey: String? = null,
        iconPng: ByteArray? = null,
    ): InterconnectResult {
        val meta = JSONObject()
            .put("packageName", packageName)
            .put("appName", appName)
            .put("title", title)
            .put("text", text)
            .put("timestampMs", timestampMs)
            .put("deviceName", phoneDisplayName(context))
            .apply {
                if (!notifKey.isNullOrBlank()) put("notifKey", notifKey)
            }
            .toString()
        val safeIcon = iconPng?.takeIf { it.size in 8..65536 }
        return execute(context, host, OP_PUSH_NOTIFICATION, meta, safeIcon, timeoutMs = 4500)
    }

    fun sendMediaControl(context: Context, host: String, action: Byte): InterconnectResult {
        val meta = JSONObject().put("action", action.toInt()).toString()
        return execute(context, host, OP_MEDIA_CONTROL, meta, null, timeoutMs = 3500)
    }

    fun openUrlOnPc(context: Context, host: String, url: String): InterconnectResult {
        val meta = JSONObject().put("url", url).toString()
        return execute(context, host, OP_OPEN_URL, meta, null, timeoutMs = 3500)
    }

    internal fun phoneDisplayName(context: Context): String = try {
            val market = android.provider.Settings.Global.getString(context.contentResolver, "market_name")?.trim()
            val custom = android.provider.Settings.Global.getString(context.contentResolver, "device_name")?.trim()
            val model = "${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL}".trim()
            custom?.takeIf { it.isNotEmpty() } ?: market?.takeIf { it.isNotEmpty() } ?: model
        } catch (_: Exception) {
            android.os.Build.MODEL ?: "Android"
        }

    private fun phoneMeta(context: Context) = JSONObject().put("deviceName", phoneDisplayName(context)).toString()

    fun pollPcInbox(
        context: Context,
        host: String,
        afterSeq: Long,
        binding: KeyVault.BindingSnapshot? = null,
        lockReceiptAfter: Long? = null,
    ): List<PcInboxItem> {
        val devName = phoneDisplayName(context)
        val meta = JSONObject()
            .put("afterSeq", afterSeq)
            .put("deviceName", devName)
            .put("lockReceiptAfter", lockReceiptAfter)
            .toString()
        val res = execute(context, host, OP_POLL_PC_INBOX, meta, null, timeoutMs = 3000, binding = binding,
            retryDiscovery = binding?.savedProfileOnly != true, allowDirectFallback = binding?.savedProfileOnly != true)
        if (!res.ok || res.status != STATUS_OK || res.jsonMeta.isNullOrBlank()) return emptyList()
        return try {
            val arr = JSONArray(res.jsonMeta)
            val list = ArrayList<PcInboxItem>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                list.add(
                    PcInboxItem(
                        seq = o.optLong("seq", 0L),
                        kind = o.optString("kind", ""),
                        url = o.optString("url").takeIf { it.isNotEmpty() && it != "null" },
                        fileId = o.optString("fileId").takeIf { it.isNotEmpty() && it != "null" },
                        fileName = o.optString("fileName").takeIf { it.isNotEmpty() && it != "null" },
                        fileSize = o.optLong("fileSize", 0L),
                    )
                )
            }
            list
        } catch (_: Exception) {
            emptyList()
        }
    }

    enum class PcFileDownloadStatus { OK, GONE, TRANSIENT_ERROR }

    data class PcFileDownloadResult(
        val status: PcFileDownloadStatus,
        val fileName: String? = null,
        val file: File? = null,
    )

    fun downloadPcFileToFile(
        context: Context,
        host: String,
        fileId: String,
        destDir: File,
        onProgress: ((Long, Long) -> Unit)? = null,
    ): Pair<String, File>? {
        val res = downloadPcFileToFileWithStatus(context, host, fileId, destDir, binding = null, onProgress = onProgress)
        return if (res.status == PcFileDownloadStatus.OK && res.fileName != null && res.file != null) {
            res.fileName to res.file
        } else {
            null
        }
    }

    fun downloadPcFileToFileWithStatus(
        context: Context,
        host: String,
        fileId: String,
        destDir: File,
        binding: KeyVault.BindingSnapshot? = null,
        onProgress: ((Long, Long) -> Unit)? = null,
    ): PcFileDownloadResult {
        destDir.mkdirs()
        val tempFile = File.createTempFile("syno_dl_", ".part", destDir)
        var offset = 0L
        var resolvedName = "syno_file.bin"
        var expectedFileSize = -1L
        var eofSeen = false
        return try {
            FileOutputStream(tempFile).use { fos ->
                while (true) {
                    if (binding != null && !KeyVault.isBindingCurrent(context, binding)) {
                        tempFile.delete()
                        return PcFileDownloadResult(PcFileDownloadStatus.TRANSIENT_ERROR)
                    }
                    val reqMeta = buildDownloadFileChunkRequestJson(
                        fileId = fileId,
                        offset = offset,
                        maxBytes = STREAM_CHUNK_BYTES,
                    )
                    var res = execute(context, host, OP_DOWNLOAD_PC_FILE, reqMeta, null, timeoutMs = 30000, binding = binding)
                    if (!res.ok && res.status != STATUS_NO_DATA) {
                        if (binding != null && !KeyVault.isBindingCurrent(context, binding)) {
                            tempFile.delete()
                            return PcFileDownloadResult(PcFileDownloadStatus.TRANSIENT_ERROR)
                        }
                        try { Thread.sleep(600L) } catch (_: InterruptedException) {}
                        res = execute(context, host, OP_DOWNLOAD_PC_FILE, reqMeta, null, timeoutMs = 30000, binding = binding)
                    }
                    if (!res.ok || res.status != STATUS_OK) {
                        tempFile.delete()
                        val st = if (res.status == STATUS_NO_DATA) PcFileDownloadStatus.GONE else PcFileDownloadStatus.TRANSIENT_ERROR
                        return PcFileDownloadResult(st)
                    }
                    val chunk = res.binaryPayload ?: ByteArray(0)
                    val meta = parseDownloadChunkMeta(res.jsonMeta, chunk.size)
                    if (meta.offset != offset || meta.fileSize < 0 ||
                        (expectedFileSize >= 0 && expectedFileSize != meta.fileSize) ||
                        (meta.fileSize > 0 && offset + chunk.size > meta.fileSize)) {
                        tempFile.delete()
                        return PcFileDownloadResult(PcFileDownloadStatus.TRANSIENT_ERROR)
                    }
                    if (offset == 0L) {
                        resolvedName = meta.fileName
                    }
                    if (meta.fileSize > 0L) {
                        expectedFileSize = meta.fileSize
                    }
                    if (chunk.isNotEmpty()) {
                        fos.write(chunk)
                        offset += chunk.size
                        onProgress?.invoke(offset, meta.fileSize)
                    }
                    if (meta.eof) {
                        eofSeen = true
                        break
                    }
                    if (chunk.isEmpty()) {
                        tempFile.delete()
                        return PcFileDownloadResult(PcFileDownloadStatus.TRANSIENT_ERROR)
                    }
                }
                fos.flush()
            }
            if (!eofSeen || (expectedFileSize > 0L && offset != expectedFileSize)) {
                tempFile.delete()
                return PcFileDownloadResult(PcFileDownloadStatus.TRANSIENT_ERROR)
            }
            PcFileDownloadResult(PcFileDownloadStatus.OK, resolvedName, tempFile)
        } catch (_: Exception) {
            tempFile.delete()
            PcFileDownloadResult(PcFileDownloadStatus.TRANSIENT_ERROR)
        }
    }

    fun ackPcFileSaved(
        context: Context,
        host: String,
        fileId: String,
        ok: Boolean,
        savedName: String? = null,
        error: String? = null,
        binding: KeyVault.BindingSnapshot? = null,
    ): Boolean {
        val meta = JSONObject()
            .put("fileId", fileId)
            .put("ok", ok)
            .put("deviceName", phoneDisplayName(context))
            .apply {
                if (!savedName.isNullOrBlank()) put("savedName", savedName)
                if (!error.isNullOrBlank()) put("error", error)
            }
            .toString()
        val res = execute(context, host, OP_ACK_PC_FILE_SAVED, meta, null, timeoutMs = 2500, binding = binding)
        // OK 或 NO_DATA（电脑端已不存在该文件记录）均视为终态，不再无限重试
        return res.ok || res.status == STATUS_NO_DATA
    }

    internal data class AndroidUpdateManifest(
        val versionCode: Int,
        val versionName: String,
        val apkFile: String,
        val sha256: String,
    )

    internal fun parseAndroidUpdateManifest(jsonText: String): AndroidUpdateManifest? {
        if (jsonText.isBlank()) return null
        val code = Regex(""""versionCode"\s*:\s*(\d+)""").find(jsonText)?.groupValues?.getOrNull(1)?.toIntOrNull() ?: 0
        val name = Regex(""""versionName"\s*:\s*"([^"]+)"""").find(jsonText)?.groupValues?.getOrNull(1)?.trim().orEmpty()
        if (code <= 0 || name.isEmpty()) return null
        val apkFile = Regex(""""apkFile"\s*:\s*"([^"]*)"""").find(jsonText)?.groupValues?.getOrNull(1)?.trim().orEmpty()
        val sha = Regex(""""sha256"\s*:\s*"([^"]*)"""").find(jsonText)?.groupValues?.getOrNull(1)?.trim()
            .orEmpty().removePrefix("sha256:").trim()
        return AndroidUpdateManifest(
            versionCode = code,
            versionName = name,
            apkFile = apkFile,
            sha256 = sha,
        )
    }

    private const val GITHUB_DOWNLOAD_PREFIX = "https://github.com/Xavier-yvxi/SynoConnect/releases/download/"
    private const val GITEE_DOWNLOAD_PREFIX = "https://gitee.com/yzsnp/SynoConnect/releases/download/"

    private fun isAllowedUpdateUrl(url: String): Boolean =
        url.startsWith(GITHUB_DOWNLOAD_PREFIX) || url.startsWith(GITEE_DOWNLOAD_PREFIX)

    private fun isChinaEnvironment(): Boolean {
        val country = java.util.Locale.getDefault().country
        if (country.equals("CN", ignoreCase = true)) return true
        val tz = java.util.TimeZone.getDefault().id
        return tz in setOf("Asia/Shanghai", "Asia/Chongqing", "Asia/Harbin", "Asia/Urumqi")
    }

    private fun fetchUpdateManifestFromUrl(url: String, currentName: String): AndroidUpdateManifest? {
        if (!isAllowedUpdateUrl(url)) return null
        return try {
            val conn = (java.net.URL(url).openConnection() as java.net.HttpURLConnection).apply {
                instanceFollowRedirects = true
                requestMethod = "GET"
                connectTimeout = 5000
                readTimeout = 5000
                setRequestProperty("User-Agent", "SynoConnect-Android/$currentName")
            }
            if (conn.responseCode !in 200..299) return null
            val text = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            parseAndroidUpdateManifest(text)
        } catch (_: Exception) {
            null
        }
    }

    internal fun extractVersionCodeForApk(text: String, apkFileName: String, apkVer: String): Int {
        if (text.isBlank()) return 0
        if (apkFileName.isNotBlank()) {
            val lineMatch = Regex(
                Regex.escape(apkFileName) + """[^\r\n]*?versionCode[\s*`:=<>/a-zA-Z"]*?(\d+)""",
                RegexOption.IGNORE_CASE
            ).find(text)?.groupValues?.getOrNull(1)?.toIntOrNull()
            if (lineMatch != null && lineMatch > 0) return lineMatch
        }
        if (apkVer.isNotBlank()) {
            val verMatch = Regex(
                """SynoConnect-""" + Regex.escape(apkVer) + """\.apk[^\r\n]*?versionCode[\s*`:=<>/a-zA-Z"]*?(\d+)""",
                RegexOption.IGNORE_CASE
            ).find(text)?.groupValues?.getOrNull(1)?.toIntOrNull()
            if (verMatch != null && verMatch > 0) return verMatch
        }
        return Regex("""versionCode[\s*`:=<>/a-zA-Z"]*?(\d+)""", RegexOption.IGNORE_CASE)
            .findAll(text)
            .mapNotNull { it.groupValues.getOrNull(1)?.toIntOrNull() }
            .distinct()
            .singleOrNull() ?: 0
    }

    data class AppUpdateCheckResult(
        val ok: Boolean,
        val hasUpdate: Boolean = false,
        val versionCode: Int = 0,
        val versionName: String = "",
        val fileSize: Long = 0L,
        val sha256: String = "",
        val message: String? = null,
        val downloadUrl: String? = null,
    )

    fun checkGitHubAppUpdate(currentName: String, currentCode: Int = 0, includeBeta: Boolean = false): AppUpdateCheckResult {
        val pool = java.util.concurrent.Executors.newFixedThreadPool(2)
        try {
            val gh = pool.submit<AppUpdateCheckResult> { checkGitHubAppUpdateInternal(currentName, currentCode, includeBeta) }
            val cn = pool.submit<AppUpdateCheckResult> { checkGiteeAppUpdateInternal(currentName, currentCode, includeBeta) }
            val results = if (isChinaEnvironment()) listOf(cn.get(), gh.get()) else listOf(gh.get(), cn.get())
            val valid = results.filter { it.ok && it.hasUpdate }
            if (valid.isEmpty()) return results.firstOrNull { it.ok } ?: results.first()
            return valid.maxBy { it.versionCode }
        } finally {
            pool.shutdownNow()
        }
    }

    private fun selectReleases(body: String, includeBeta: Boolean): List<JSONObject> {
        val rows = org.json.JSONArray(body)
        val candidates = mutableListOf<Pair<List<Int>, JSONObject>>()
        for (i in 0 until rows.length()) {
            val row = rows.optJSONObject(i) ?: continue
            if (row.optBoolean("draft")) continue
            val order = BetaRelease.rank(row.optString("tag_name"), row.optBoolean("prerelease"), includeBeta) ?: continue
            val assets = row.optJSONArray("assets") ?: continue
            if ((0 until assets.length()).none {
                val asset = assets.optJSONObject(it)
                asset != null && asset.optString("name").endsWith(".apk", true) &&
                    isAllowedUpdateUrl(asset.optString("browser_download_url"))
            }) continue
            candidates.add(order to row)
        }
        return candidates.sortedWith { left, right ->
            when {
                BetaRelease.newer(left.first, right.first) -> -1
                BetaRelease.newer(right.first, left.first) -> 1
                else -> 0
            }
        }.map { it.second }
    }

    private fun checkGiteeAppUpdateInternal(currentName: String, currentCode: Int, includeBeta: Boolean): AppUpdateCheckResult {
        return try {
            val conn = (java.net.URL("https://gitee.com/api/v5/repos/yzsnp/SynoConnect/releases?per_page=100").openConnection() as java.net.HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 7000
                readTimeout = 7000
                setRequestProperty("User-Agent", "SynoConnect-Android/$currentName")
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                return AppUpdateCheckResult(ok = false, message = "Gitee 检查更新失败 (HTTP $code)")
            }
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val results = selectReleases(body, includeBeta).map { readGiteeCandidate(it, currentName, currentCode) }
            results.filter { it.ok && it.hasUpdate }.maxByOrNull { it.versionCode }
                ?: results.firstOrNull { it.ok }
                ?: results.firstOrNull()
                ?: AppUpdateCheckResult(ok = false, message = "没有匹配的 Android 发布包")
        } catch (e: Exception) {
            AppUpdateCheckResult(ok = false, message = "检查更新异常: ${e.message}")
        }

    }

    private fun readGiteeCandidate(root: JSONObject, currentName: String, currentCode: Int): AppUpdateCheckResult {
        return try {
            val releaseNotes = root.optString("body", "")
            val assets = root.optJSONArray("assets")
            var apkUrl: String? = null
            var apkName = ""
            var apkVer = ""
            var apkSha256 = ""
            var manifestUrl: String? = null
            val apkAssets = mutableListOf<JSONObject>()
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val a = assets.optJSONObject(i) ?: continue
                    val name = a.optString("name", "")
                    val dl = a.optString("browser_download_url", "").takeIf { isAllowedUpdateUrl(it) }
                    if (name.equals("android-update.json", ignoreCase = true) || name.equals("update.json", ignoreCase = true)) {
                        manifestUrl = dl
                    } else if (name.startsWith("SynoConnect-", ignoreCase = true) && name.endsWith(".apk", ignoreCase = true) && dl != null) {
                        apkAssets.add(a)
                    }
                }
            }
            val manifest = manifestUrl?.let { fetchUpdateManifestFromUrl(it, currentName) }
            val asset = if (manifest != null) {
                apkAssets.firstOrNull { it.optString("name") == manifest.apkFile }
                    ?: return AppUpdateCheckResult(ok = false, message = "Gitee 更新清单指定的 APK 附件不存在")
            } else {
                apkAssets.firstOrNull()
            }
            if (asset != null) {
                apkName = asset.optString("name")
                apkUrl = asset.optString("browser_download_url").takeIf { isAllowedUpdateUrl(it) }
                apkVer = apkName.removePrefix("SynoConnect-").removeSuffix(".apk")
            }
            if (apkUrl.isNullOrBlank()) {
                return AppUpdateCheckResult(ok = false, message = "Gitee Release 未包含 APK 附件")
            }
            if (manifest != null) {
                if (manifest.versionName.isNotBlank()) apkVer = manifest.versionName
                if (manifest.sha256.isNotBlank()) apkSha256 = manifest.sha256
            }
            val parsedCode = manifest?.versionCode ?: extractVersionCodeForApk(releaseNotes, apkName, apkVer)
            val cmp = compareDotVersion(apkVer, currentName)
            val hasNew = cmp >= 0 && parsedCode > currentCode
            if (hasNew && !validUpdateHash(apkSha256))
                return AppUpdateCheckResult(ok = false, message = "更新包缺少有效 SHA-256")
            AppUpdateCheckResult(
                ok = true,
                hasUpdate = hasNew,
                versionCode = parsedCode,
                versionName = apkVer,
                sha256 = apkSha256,
                message = if (hasNew) "Gitee 发现新版本 v$apkVer" else "当前已是最新版本 ($currentName)",
                downloadUrl = apkUrl
            )
        } catch (e: Exception) {
            AppUpdateCheckResult(ok = false, message = "Gitee 检查更新异常: ${e.message}")
        }
    }

    private fun checkGitHubAppUpdateInternal(currentName: String, currentCode: Int, includeBeta: Boolean): AppUpdateCheckResult {
        return try {
            val conn = (java.net.URL("https://api.github.com/repos/Xavier-yvxi/SynoConnect/releases?per_page=100").openConnection() as java.net.HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 8000
                readTimeout = 8000
                setRequestProperty("User-Agent", "SynoConnect-Android/$currentName")
                setRequestProperty("Accept", "application/vnd.github+json")
            }
            val code = conn.responseCode
            if (!includeBeta && (code == 403 || code == 429)) {
                checkGitHubAppUpdateViaWeb(currentName, currentCode)?.let { return it }
            }
            if (code !in 200..299) {
                return AppUpdateCheckResult(ok = false, message = "GitHub 检查更新失败 (HTTP $code)")
            }
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val results = selectReleases(body, includeBeta).map { readGitHubCandidate(it, currentName, currentCode) }
            results.filter { it.ok && it.hasUpdate }.maxByOrNull { it.versionCode }
                ?: results.firstOrNull { it.ok }
                ?: results.firstOrNull()
                ?: AppUpdateCheckResult(ok = false, message = "没有匹配的 Android 发布包")
        } catch (e: Exception) {
            AppUpdateCheckResult(ok = false, message = "检查更新异常: ${e.message}")
        }

    }

    private fun readGitHubCandidate(root: JSONObject, currentName: String, currentCode: Int): AppUpdateCheckResult {
        return try {
            val releaseNotes = root.optString("body", "")
            val assets = root.optJSONArray("assets")
            var apkUrl: String? = null
            var apkName = ""
            var apkSize = 0L
            var apkVer = ""
            var apkSha256 = ""
            var manifestUrl: String? = null
            val apkAssets = mutableListOf<JSONObject>()
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val a = assets.optJSONObject(i) ?: continue
                    val name = a.optString("name", "")
                    if (name.equals("android-update.json", ignoreCase = true) || name.equals("update.json", ignoreCase = true)) {
                        manifestUrl = a.optString("browser_download_url", "").takeIf { it.isNotBlank() }
                    } else if (name.startsWith("SynoConnect-", ignoreCase = true) && name.endsWith(".apk", ignoreCase = true)) {
                        apkAssets.add(a)
                    }
                }
            }
            val manifest = manifestUrl?.let { fetchUpdateManifestFromUrl(it, currentName) }
            val asset = if (manifest != null) {
                apkAssets.firstOrNull { it.optString("name") == manifest.apkFile }
                    ?: return AppUpdateCheckResult(ok = false, message = "更新清单指定的 APK 附件不存在")
            } else {
                apkAssets.firstOrNull()
            }
            if (asset != null) {
                apkName = asset.optString("name")
                apkUrl = asset.optString("browser_download_url").takeIf { isAllowedUpdateUrl(it) }
                apkSize = asset.optLong("size", 0L)
                apkVer = apkName.removePrefix("SynoConnect-").removeSuffix(".apk")
                val digest = asset.optString("digest").trim()
                if (digest.startsWith("sha256:", ignoreCase = true)) apkSha256 = digest.substring(7).trim()
            }
            if (apkUrl.isNullOrBlank()) {
                return AppUpdateCheckResult(ok = false, message = "GitHub Release 未包含 APK 附件")
            }
            if (manifest != null) {
                if (manifest.versionName.isNotBlank()) apkVer = manifest.versionName
                if (apkSha256.isNotBlank() && manifest.sha256.isNotBlank() &&
                    !apkSha256.equals(manifest.sha256, ignoreCase = true))
                    return AppUpdateCheckResult(ok = false, message = "GitHub 与更新清单的 SHA-256 不一致，已停止更新")
                if (apkSha256.isBlank() && manifest.sha256.isNotBlank()) apkSha256 = manifest.sha256
            }
            val parsedCode = manifest?.versionCode ?: extractVersionCodeForApk(releaseNotes, apkName, apkVer)
            val cmp = compareDotVersion(apkVer, currentName)
            val hasNew = cmp >= 0 && parsedCode > currentCode
            if (hasNew && !validUpdateHash(apkSha256))
                return AppUpdateCheckResult(ok = false, message = "更新包缺少有效 SHA-256")
            AppUpdateCheckResult(
                ok = true,
                hasUpdate = hasNew,
                versionCode = parsedCode,
                versionName = apkVer,
                fileSize = apkSize,
                sha256 = apkSha256,
                message = if (hasNew) "GitHub 发现新版本 v$apkVer" else "当前已是最新版本 ($currentName)",
                downloadUrl = apkUrl
            )
        } catch (e: Exception) {
            AppUpdateCheckResult(ok = false, message = "GitHub 检查更新异常: ${e.message}")
        }
    }

    private fun checkGitHubAppUpdateViaWeb(currentName: String, currentCode: Int = 0): AppUpdateCheckResult? {
        return try {
            val conn = (java.net.URL("https://github.com/Xavier-yvxi/SynoConnect/releases/latest").openConnection() as java.net.HttpURLConnection).apply {
                instanceFollowRedirects = false
                requestMethod = "GET"
                connectTimeout = 8000
                readTimeout = 8000
                setRequestProperty("User-Agent", "SynoConnect-Android/$currentName")
            }
            val loc = conn.getHeaderField("Location")?.trim().orEmpty()
            val marker = "/releases/tag/"
            val idx = loc.indexOf(marker, ignoreCase = true)
            if (idx < 0) return null
            val tag = loc.substring(idx + marker.length).trim().trim('/')
            if (BetaRelease.rank(tag, false, false) == null) return null
            val assetsConn = (java.net.URL("https://github.com/Xavier-yvxi/SynoConnect/releases/expanded_assets/$tag").openConnection() as java.net.HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 8000
                readTimeout = 8000
                setRequestProperty("User-Agent", "SynoConnect-Android/$currentName")
            }
            if (assetsConn.responseCode !in 200..299) return null
            val html = assetsConn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val manifest = fetchUpdateManifestFromUrl(
                "https://github.com/Xavier-yvxi/SynoConnect/releases/download/$tag/android-update.json",
                currentName
            )
            val apkLinks = Regex("""href="(/Xavier-yvxi/SynoConnect/releases/download/[^"]+/SynoConnect-([^"/]+)\.apk)"""").findAll(html)
            val m = if (manifest != null) {
                apkLinks.firstOrNull { it.groupValues[1].substringAfterLast('/') == manifest.apkFile }
                    ?: return AppUpdateCheckResult(ok = false, message = "更新清单指定的 APK 附件不存在")
            } else {
                apkLinks.firstOrNull() ?: return null
            }
            val relPath = m.groupValues[1]
            var apkVer = m.groupValues[2]
            val apkName = relPath.substringAfterLast('/')
            var apkSha256 = ""
            var parsedCode = 0
            if (manifest != null) {
                parsedCode = manifest.versionCode
                if (manifest.versionName.isNotBlank()) apkVer = manifest.versionName
                apkSha256 = manifest.sha256
            } else {
                try {
                    val tagConn = (java.net.URL("https://github.com/Xavier-yvxi/SynoConnect/releases/tag/$tag").openConnection() as java.net.HttpURLConnection).apply {
                        requestMethod = "GET"
                        connectTimeout = 6000
                        readTimeout = 6000
                        setRequestProperty("User-Agent", "SynoConnect-Android/$currentName")
                    }
                    if (tagConn.responseCode in 200..299) {
                        val tagHtml = tagConn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                        parsedCode = extractVersionCodeForApk(tagHtml, apkName, apkVer)
                    }
                } catch (_: Exception) {
                }
            }
            val cmp = compareDotVersion(apkVer, currentName)
            val hasNew = cmp >= 0 && parsedCode > currentCode
            if (hasNew && !validUpdateHash(apkSha256))
                return AppUpdateCheckResult(ok = false, message = "更新包缺少有效 SHA-256")
            AppUpdateCheckResult(
                ok = true,
                hasUpdate = hasNew,
                versionCode = parsedCode,
                versionName = apkVer,
                sha256 = apkSha256,
                message = if (hasNew) "GitHub 发现新版本 v$apkVer" else "当前已是最新版本 ($currentName)",
                downloadUrl = "https://github.com$relPath"
            )
        } catch (_: Exception) {
            null
        }
    }

    internal fun validUpdateHash(value: String) = Regex("[0-9a-fA-F]{64}").matches(value.trim())

    @Suppress("DEPRECATION")
    internal fun matchesInstalledApp(ctx: Context, apk: File, expected: AppUpdateCheckResult): Boolean {
        val pm = ctx.packageManager
        val modern = android.os.Build.VERSION.SDK_INT >= 28
        val flags = if (modern) android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES
                    else android.content.pm.PackageManager.GET_SIGNATURES
        fun signers(pkg: android.content.pm.PackageInfo) =
            (if (modern) pkg.signingInfo?.apkContentsSigners else pkg.signatures)?.toSet().orEmpty()
        fun code(pkg: android.content.pm.PackageInfo) = if (modern) pkg.longVersionCode else pkg.versionCode.toLong()
        return try {
            val current = pm.getPackageInfo(ctx.packageName, flags)
            val candidate = pm.getPackageArchiveInfo(apk.absolutePath, flags) ?: return false
            val trusted = signers(current)
            candidate.packageName == ctx.packageName && trusted.isNotEmpty() && trusted == signers(candidate) &&
                code(candidate) > code(current) &&
                (expected.versionCode <= 0 || code(candidate) == expected.versionCode.toLong()) &&
                (expected.versionName.isBlank() || candidate.versionName == expected.versionName)
        } catch (_: Exception) { false }
    }

    internal fun verifyUpdateDigest(actual: ByteArray, expected: String, size: Long, expectedSize: Long): Boolean {
        if (!validUpdateHash(expected) || size <= 0 || (expectedSize > 0 && size != expectedSize)) return false
        return toHexLower(actual).equals(expected.trim(), ignoreCase = true)
    }

    fun downloadGitHubApk(
        context: Context,
        downloadUrl: String,
        expectedSha256: String,
        expectedSize: Long,
        onProgress: ((Long, Long) -> Unit)? = null,
    ): File? {
        if (!validUpdateHash(expectedSha256) ||
            !isAllowedUpdateUrl(downloadUrl)) return null
        var connection: java.net.HttpURLConnection? = null
        var partial: File? = null
        return try {
            val conn = (java.net.URL(downloadUrl).openConnection() as java.net.HttpURLConnection).apply {
                connection = this
                instanceFollowRedirects = true
                connectTimeout = 15000
                readTimeout = 60000
                setRequestProperty("User-Agent", "SynoConnect-Android")
            }
            if (conn.responseCode !in 200..299) return null
            val totalBytes = conn.contentLengthLong.takeIf { it > 0L } ?: expectedSize.coerceAtLeast(0L)
            val dir = File(context.cacheDir, "updates").apply { mkdirs() }
            val out = File.createTempFile("synoconnect-", ".part", dir)
            partial = out
            val md = MessageDigest.getInstance("SHA-256")
            var downloaded = 0L
            var lastNotifyMs = 0L
            onProgress?.invoke(0L, totalBytes)
            conn.inputStream.use { inp ->
                FileOutputStream(out).use { fos ->
                    val buf = ByteArray(65536)
                    while (true) {
                        val n = inp.read(buf)
                        if (n <= 0) break
                        md.update(buf, 0, n)
                        fos.write(buf, 0, n)
                        downloaded += n
                        val now = System.currentTimeMillis()
                        if (now - lastNotifyMs >= 100L || (totalBytes > 0L && downloaded >= totalBytes)) {
                            lastNotifyMs = now
                            onProgress?.invoke(downloaded, totalBytes)
                        }
                    }
                }
            }
            if (out.length() <= 100_000L || !verifyUpdateDigest(md.digest(), expectedSha256, out.length(), expectedSize))
                return null
            val apk = File(dir, "synoconnect_github_update.apk")
            if (out.renameTo(apk)) apk else null
        } catch (_: Exception) {
            null
        } finally {
            partial?.delete()
            connection?.disconnect()
        }
    }

    fun compareVersionNames(a: String, b: String): Int = compareDotVersion(a, b)

    private fun compareDotVersion(a: String, b: String): Int {
        val pa = a.trim().trimStart('v', 'V').split('.').map { it.toIntOrNull() ?: 0 }
        val pb = b.trim().trimStart('v', 'V').split('.').map { it.toIntOrNull() ?: 0 }
        val n = maxOf(pa.size, pb.size)
        for (i in 0 until n) {
            val va = pa.getOrElse(i) { 0 }
            val vb = pb.getOrElse(i) { 0 }
            if (va != vb) return va.compareTo(vb)
        }
        return 0
    }

    fun checkAppUpdate(context: Context, host: String, currentCode: Int, currentName: String): AppUpdateCheckResult {
        val meta = JSONObject()
            .put("versionCode", currentCode)
            .put("versionName", currentName)
            .toString()
        val res = execute(context, host, OP_CHECK_APP_UPDATE, meta, null, timeoutMs = 4000)
        if (!res.ok || res.jsonMeta.isNullOrBlank()) {
            return AppUpdateCheckResult(ok = false, message = res.message ?: "检查更新失败")
        }
        return try {
            val o = JSONObject(res.jsonMeta)
            val macs = o.optJSONArray("pcMacs")
            if (macs != null && macs.length() > 0) {
                val firstMac = macs.optString(0).trim()
                if (firstMac.isNotEmpty()) {
                    with(KeyVault) { context.pcMacAddress = firstMac }
                }
            }
            AppUpdateCheckResult(
                ok = true,
                hasUpdate = o.optBoolean("hasUpdate", false),
                versionCode = o.optInt("versionCode", 0),
                versionName = o.optString("versionName", ""),
                fileSize = o.optLong("fileSize", 0L),
                sha256 = o.optString("sha256", ""),
                message = o.optString("message").takeIf { it.isNotEmpty() && it != "null" },
            )
        } catch (e: Exception) {
            AppUpdateCheckResult(ok = false, message = "解析更新信息失败: ${e.message}")
        }
    }

    /**
     * 校验 P2P 更新包：必须提供 64 位十六进制 SHA-256 且匹配；若检查更新时给出了文件大小则必须一致。
     * 旧实现在 sha256 为空时直接跳过校验（fail-open），且从不比较大小，随后可能被 Root `pm install -d` 静默安装。
     */
    internal fun verifyUpdatePayload(bytes: ByteArray, expectedSha256: String, expectedSize: Long): Boolean {
        return verifyUpdateDigest(MessageDigest.getInstance("SHA-256").digest(bytes), expectedSha256, bytes.size.toLong(), expectedSize)
    }

    fun downloadAppUpdate(
        context: Context,
        host: String,
        expectedSha256: String,
        expectedSize: Long = 0L,
    ): java.io.File? {
        if (!validUpdateHash(expectedSha256)) return null
        val res = execute(context, host, OP_DOWNLOAD_APP_UPDATE, null, null, timeoutMs = 45000)
        if (!res.ok || res.status != STATUS_OK || res.binaryPayload == null) return null
        val bytes = res.binaryPayload
        if (!verifyUpdatePayload(bytes, expectedSha256, expectedSize)) return null
        val dir = java.io.File(context.cacheDir, "updates").apply { mkdirs() }
        val outFile = java.io.File(dir, "synoconnect_update.apk")
        val tmp = java.io.File(dir, "synoconnect_update.apk.part")
        return try {
            // 先写临时文件再改名，避免安装器读到写了一半的 APK（磁盘满等 IO 异常时也不会留下损坏文件）
            tmp.writeBytes(bytes)
            if (outFile.exists()) outFile.delete()
            if (!tmp.renameTo(outFile)) {
                tmp.delete()
                null
            } else {
                outFile
            }
        } catch (_: Exception) {
            tmp.delete()
            null
        }
    }

    fun sendCallState(context: Context, host: String, state: String, caller: String? = null): InterconnectResult {
        val meta = JSONObject().apply {
            put("state", state)
            if (!caller.isNullOrBlank()) put("caller", caller)
        }.toString()
        return execute(context, host, OP_CALL_STATE, meta, null, timeoutMs = 4000)
    }

    fun findPc(context: Context, host: String): InterconnectResult =
        execute(context, host, OP_FIND_PC, phoneMeta(context), null, timeoutMs = 5000)

    fun shareOwnerToken(context: Context): String {
        val raw = "syno-owner:" + SynoShareManager.deviceId(context)
        val digest = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun sendDeviceStatus(
        context: Context,
        host: String,
        batteryPct: Int,
        isCharging: Boolean,
        wifiSsid: String?,
        deviceName: String?,
        targetBinding: KeyVault.BindingSnapshot? = null,
    ): InterconnectResult {
        val caps = TransportCapabilityDetector.detect(context)
        val meta = JSONObject().apply {
            put("batteryPct", batteryPct)
            put("isCharging", isCharging)
            if (!wifiSsid.isNullOrBlank()) put("wifiSsid", wifiSsid)
            put("deviceName", phoneDisplayName(context).ifBlank { deviceName.orEmpty() })
            put("bluetooth6Supported", caps.bluetooth6Supported)
            put("wifiAwareSupported", caps.wifiAwareSupported)
            put("bluetoothVersion", caps.bluetoothLabel)
            put("shareOwnerToken", shareOwnerToken(context))
        }.toString()
        val binding = targetBinding ?: KeyVault.captureBindingSnapshot(context, host)
            ?: return InterconnectResult(ok = false, message = "尚未配对")
        val result = execute(context, host, OP_DEVICE_STATUS, meta, null, timeoutMs = 4000, binding = binding,
            retryDiscovery = !binding.savedProfileOnly, allowDirectFallback = !binding.savedProfileOnly)
        if (result.ok) {
            val model = result.jsonMeta?.let { runCatching { JSONObject(it).optString("computerModel", "") }.getOrNull() }
            if (!model.isNullOrBlank() && KeyVault.updateDefaultPcName(context, binding, model))
                ProximityService.notifyPairedPcNameChanged()
        }
        return result
    }

    fun sendClipboardImage(context: Context, host: String, fileName: String, imageBytes: ByteArray): InterconnectResult {
        val meta = JSONObject().apply {
            put("fileName", fileName)
        }.toString()
        return execute(context, host, OP_CLIPBOARD_IMAGE, meta, imageBytes, timeoutMs = 15000)
    }

    fun requestWifiDirectCode(context: Context, host: String?): Pair<Boolean, String> {
        val cleanHost = host?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanHost != null) {
            val lanRes = execute(context, cleanHost, OP_REQUEST_WIFI_DIRECT, null, null, timeoutMs = 8000)
            if (lanRes.ok && !lanRes.jsonMeta.isNullOrBlank()) {
                val code = runCatching { JSONObject(lanRes.jsonMeta).optString("code", "") }.getOrNull().orEmpty()
                if (DirectWifi.accepts(code)) return true to code
            }
        }
        val bleSnap = PcControlClient.execute(context, cleanHost ?: "", RemoteCommand.REQUEST_WIFI_DIRECT)
        val msg = bleSnap.message.orEmpty()
        if (bleSnap.ok && DirectWifi.accepts(msg)) return true to msg
        return false to (msg.ifBlank { "无法从电脑获取直连凭证，请确认已配对且电脑端运行中" })
    }

    fun buildUdpKeyInput(pcId: ByteArray): ByteArray =
        ByteArray(UDP_ENC_LABEL.size + pcId.size).apply {
            System.arraycopy(UDP_ENC_LABEL, 0, this, 0, UDP_ENC_LABEL.size)
            System.arraycopy(pcId, 0, this, UDP_ENC_LABEL.size, pcId.size)
        }

    fun buildUdpRemoteMovePacketWithDerivedKey(
        pcId: ByteArray,
        udpKey: ByteArray,
        sessionId: Int,
        seq: Long,
        dx: Int,
        dy: Int,
    ): ByteArray {
        val iv = ByteBuffer.allocate(IV_LEN).order(ByteOrder.BIG_ENDIAN).apply {
            putInt(sessionId)
            putLong(seq)
        }.array()
        val aad = ByteArray(UDP_MAGIC.size + pcId.size + IV_LEN).apply {
            System.arraycopy(UDP_MAGIC, 0, this, 0, UDP_MAGIC.size)
            System.arraycopy(pcId, 0, this, UDP_MAGIC.size, pcId.size)
            System.arraycopy(iv, 0, this, UDP_MAGIC.size + pcId.size, IV_LEN)
        }
        val plain = ByteBuffer.allocate(9).order(ByteOrder.BIG_ENDIAN).apply {
            put(OP_REMOTE_INPUT)
            putInt(dx)
            putInt(dy)
        }.array()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(udpKey, "AES"), GCMParameterSpec(TAG_LEN * 8, iv))
            updateAAD(aad)
        }
        val cipherAndTag = cipher.doFinal(plain)
        return ByteArray(aad.size + cipherAndTag.size).apply {
            System.arraycopy(aad, 0, this, 0, aad.size)
            System.arraycopy(cipherAndTag, 0, this, aad.size, cipherAndTag.size)
        }
    }

    fun buildUdpRemoteMovePacket(
        pcId: ByteArray,
        key: ByteArray,
        sessionId: Int,
        seq: Long,
        dx: Int,
        dy: Int,
    ): ByteArray {
        val udpKey = javax.crypto.Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(key, "HmacSHA256"))
            update(buildUdpKeyInput(pcId))
        }.doFinal()
        return buildUdpRemoteMovePacketWithDerivedKey(pcId, udpKey, sessionId, seq, dx, dy)
    }

    fun sendRemoteMoveUdp(
        context: Context,
        host: String,
        sessionId: Int,
        seq: Long,
        dx: Int,
        dy: Int,
        port: Int = DEFAULT_PORT,
    ): Boolean {
        val cleanHost = host.trim()
        if (cleanHost.isEmpty()) return false
        val snap = KeyVault.captureBindingSnapshot(context, cleanHost) ?: return false
        if (!KeyVault.isBindingCurrent(context, snap)) return false
        val udpKey: ByteArray
        val addr: java.net.InetAddress
        synchronized(udpLock) {
            if (cachedUdpKey == null || cachedUdpEpoch != snap.epoch || cachedUdpPcId?.contentEquals(snap.pcId) != true) {
                cachedUdpKey = KeyVault.deriveUdpTouchpadKey(context, snap) ?: return false
                cachedUdpPcId = snap.pcId
                cachedUdpEpoch = snap.epoch
            }
            udpKey = cachedUdpKey!!
            if (cachedUdpAddr == null || cachedUdpHost != cleanHost) {
                cachedUdpAddr = runCatching { java.net.InetAddress.getByName(cleanHost) }.getOrNull() ?: return false
                cachedUdpHost = cleanHost
            }
            addr = cachedUdpAddr!!
        }
        return try {
            val packetBytes = buildUdpRemoteMovePacketWithDerivedKey(snap.pcId, udpKey, sessionId, seq, dx, dy)
            val pkt = java.net.DatagramPacket(packetBytes, packetBytes.size, addr, port)
            synchronized(udpLock) {
                val sock = udpSocket?.takeIf { !it.isClosed } ?: java.net.DatagramSocket().also { udpSocket = it }
                DirectWifi.bind(sock, cleanHost)
                sock.send(pkt)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    fun sendRemoteInput(
        context: Context,
        host: String,
        kind: String,
        dx: Int = 0,
        dy: Int = 0,
        delta: Int = 0,
        button: String? = null,
        action: String? = null,
        shouldSend: () -> Boolean = { true },
    ): InterconnectResult {
        val meta = JSONObject().apply {
            put("kind", kind)
            if (dx != 0) put("dx", dx)
            if (dy != 0) put("dy", dy)
            if (delta != 0) put("delta", delta)
            if (!button.isNullOrBlank()) put("button", button)
            if (!action.isNullOrBlank()) put("action", action)
        }.toString()
        return execute(context, host, OP_REMOTE_INPUT, meta, null, timeoutMs = 800,
            retryDiscovery = false, allowDirectFallback = kind != "scroll", shouldSend = shouldSend)
    }

    /** 发送局域网 Wake-on-LAN Magic Packet (UDP 端口 9)。 */
    fun sendWakeOnLan(macAddress: String, targetHostIp: String? = null): Result<String> = runCatching {
        val cleaned = macAddress.trim().replace(":", "").replace("-", "").replace(".", "")
        require(cleaned.length == 12 && cleaned.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            "MAC 地址格式无效（示例：AA:BB:CC:DD:EE:FF）"
        }
        val mac = ByteArray(6) { i -> cleaned.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        val packet = ByteArray(102)
        java.util.Arrays.fill(packet, 0, 6, 0xFF.toByte())
        for (i in 0 until 16) {
            System.arraycopy(mac, 0, packet, 6 + i * 6, 6)
        }
        val targets = linkedSetOf("255.255.255.255")
        if (!targetHostIp.isNullOrBlank()) {
            val parts = targetHostIp.trim().split('.')
            if (parts.size == 4) targets.add("${parts[0]}.${parts[1]}.${parts[2]}.255")
        }
        java.net.DatagramSocket().use { sock ->
            sock.broadcast = true
            for (ip in targets) {
                val addr = java.net.InetAddress.getByName(ip)
                sock.send(java.net.DatagramPacket(packet, packet.size, addr, 9))
            }
        }
        "已发送 WoL 唤醒包至 $macAddress"
    }

    private fun readExact(input: InputStream, len: Int): ByteArray {
        val buf = ByteArray(len)
        var off = 0
        while (off < len) {
            val n = input.read(buf, off, len - off)
            if (n < 0) throw EOFException("对端关闭连接")
            off += n
        }
        return buf
    }
}
