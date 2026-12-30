package com.btproximity

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import org.json.JSONObject
import java.io.EOFException
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

enum class ShareVisibility(val code: Int, val label: String) {
    SELF_ONLY(0, "仅配对互传"),
    EVERYONE_10MIN(1, "所有人可见（10分钟）"),
    OFF(2, "关闭");

    companion object {
        fun fromCode(code: Int): ShareVisibility = entries.firstOrNull { it.code == code } ?: SELF_ONLY
    }
}

data class SynoSharePeer(
    val deviceId: String,
    val deviceName: String,
    val platform: String,
    val ip: String,
    val port: Int,
)

data class SynoShareOffer(
    val id: String,
    val senderId: String,
    val senderName: String,
    val senderPlatform: String,
    val fileName: String,
    val fileSize: Long,
    val sha256: String,
    val remoteIp: String,
    val decision: CompletableFuture<Boolean>,
)

/**
 * Syno互传（跨用户附近文件互传，类似小米互传）：
 * - 默认仅对自己设备可见（SELF_ONLY）
 * - 支持所有人可见 10 分钟（到期自动恢复 SELF_ONLY）及关闭（OFF）
 */
object SynoShareManager {
    const val DEFAULT_PORT = 47826
    const val EVERYONE_DURATION_MS = 10 * 60 * 1000L
    private const val PREFS = "syno_share"
    private const val KEY_VIS = "visibility"
    private const val KEY_UNTIL = "everyone_until_ms"
    private const val KEY_DEVICE_ID = "device_id"

    private val running = AtomicBoolean(false)
    private var tcpServer: ServerSocket? = null
    private var udpSocket: DatagramSocket? = null
    private val receiveSlot = java.util.concurrent.Semaphore(1)
    @Volatile var pendingOffer: SynoShareOffer? = null
    @Volatile var onIncomingOfferChanged: ((SynoShareOffer?) -> Unit)? = null
    @Volatile var onVisibilityChanged: (() -> Unit)? = null
    @Volatile var onFileSaved: ((String) -> Unit)? = null

    fun deviceId(ctx: Context): String {
        val prefs = ctx.applicationContext.getSharedPreferences(PREFS, 0)
        return prefs.getString(KEY_DEVICE_ID, null)
            ?: UUID.randomUUID().toString().also { prefs.edit().putString(KEY_DEVICE_ID, it).apply() }
    }

    fun getVisibility(ctx: Context, nowMs: Long = System.currentTimeMillis()): Pair<ShareVisibility, Int> {
        val prefs = ctx.applicationContext.getSharedPreferences(PREFS, 0)
        val raw = ShareVisibility.fromCode(prefs.getInt(KEY_VIS, ShareVisibility.SELF_ONLY.code))
        if (raw == ShareVisibility.EVERYONE_10MIN) {
            val until = prefs.getLong(KEY_UNTIL, 0L)
            val rem = until - nowMs
            if (rem <= 0L) {
                prefs.edit().putInt(KEY_VIS, ShareVisibility.SELF_ONLY.code).putLong(KEY_UNTIL, 0L).apply()
                onVisibilityChanged?.invoke()
                return ShareVisibility.SELF_ONLY to 0
            }
            return ShareVisibility.EVERYONE_10MIN to kotlin.math.ceil(rem / 1000.0).toInt()
        }
        return raw to 0
    }

    fun setVisibility(ctx: Context, mode: ShareVisibility, nowMs: Long = System.currentTimeMillis()) {
        val prefs = ctx.applicationContext.getSharedPreferences(PREFS, 0)
        val until = if (mode == ShareVisibility.EVERYONE_10MIN) nowMs + EVERYONE_DURATION_MS else 0L
        prefs.edit().putInt(KEY_VIS, mode.code).putLong(KEY_UNTIL, until).apply()
        onVisibilityChanged?.invoke()
    }

    fun cycleVisibility(ctx: Context): ShareVisibility {
        val (cur, _) = getVisibility(ctx)
        val next = when (cur) {
            ShareVisibility.SELF_ONLY -> ShareVisibility.EVERYONE_10MIN
            ShareVisibility.EVERYONE_10MIN -> ShareVisibility.OFF
            ShareVisibility.OFF -> ShareVisibility.SELF_ONLY
        }
        setVisibility(ctx, next)
        return next
    }

    fun start(ctx: Context) {
        if (!running.compareAndSet(false, true)) return
        val appCtx = ctx.applicationContext
        val selfId = deviceId(appCtx)

        kotlin.concurrent.thread(isDaemon = true, name = "SynoShareUdp") {
            try {
                val sock = DatagramSocket(DEFAULT_PORT).apply { broadcast = true }
                udpSocket = sock
                val buf = ByteArray(4096)
                while (running.get()) {
                    val pkt = DatagramPacket(buf, buf.size)
                    sock.receive(pkt)
                    val msg = runCatching { JSONObject(String(pkt.data, 0, pkt.length, Charsets.UTF_8)) }.getOrNull() ?: continue
                    if (msg.optString("type") != "SYNO_SHARE_DISC") continue
                    if (msg.optString("senderId") == selfId) continue
                    val (vis, _) = getVisibility(appCtx)
                    if (vis != ShareVisibility.EVERYONE_10MIN) continue
                    val reply = JSONObject().apply {
                        put("type", "SYNO_SHARE_HERE")
                        put("deviceId", selfId)
                        put("deviceName", InterconnectClient.phoneDisplayName(appCtx))
                        put("platform", "Android")
                        put("port", DEFAULT_PORT)
                    }.toString().toByteArray(Charsets.UTF_8)
                    sock.send(DatagramPacket(reply, reply.size, pkt.address, pkt.port))
                }
            } catch (_: Exception) {
            }
        }

        kotlin.concurrent.thread(isDaemon = true, name = "SynoShareTcp") {
            try {
                val ss = ServerSocket(DEFAULT_PORT)
                tcpServer = ss
                while (running.get()) {
                    val client = ss.accept()
                    if (!receiveSlot.tryAcquire()) {
                        client.close()
                        continue
                    }
                    kotlin.concurrent.thread(isDaemon = true, name = "SynoShareConn") {
                        try { handleIncoming(appCtx, client) }
                        finally { receiveSlot.release() }
                    }
                }
            } catch (_: Exception) {
            }
        }
    }

    fun stop() {
        running.set(false)
        runCatching { tcpServer?.close() }
        runCatching { udpSocket?.close() }
        tcpServer = null
        udpSocket = null
    }

    fun respondToOffer(id: String, accepted: Boolean) {
        val offer = pendingOffer?.takeIf { it.id == id } ?: return
        pendingOffer = null
        offer.decision.complete(accepted)
        onIncomingOfferChanged?.invoke(null)
    }

    private fun handleIncoming(ctx: Context, socket: Socket) {
        socket.use { sock ->
            sock.soTimeout = 45000
            val input = sock.getInputStream()
            val out = sock.getOutputStream()
            val offerJson = runCatching { JSONObject(readFrameString(input, 65536)) }.getOrNull() ?: return
            val fileName = offerJson.optString("fileName").trim()
            val fileSize = offerJson.optLong("fileSize", -1L)
            if (fileName.isEmpty() || fileSize < 0L || fileSize > InterconnectClient.MAX_STREAM_FILE_BYTES) {
                writeFrameJson(out, JSONObject().put("accepted", false).put("reason", "无效文件请求"))
                return
            }
            val (vis, _) = getVisibility(ctx)
            if (vis != ShareVisibility.EVERYONE_10MIN) {
                writeFrameJson(out, JSONObject().put("accepted", false).put("reason", "对方未开启对所有人可见"))
                return
            }

            val decision = CompletableFuture<Boolean>()
            val offer = SynoShareOffer(
                id = UUID.randomUUID().toString(),
                senderId = offerJson.optString("senderId"),
                senderName = offerJson.optString("senderName").ifBlank { sock.inetAddress.hostAddress ?: "未知设备" },
                senderPlatform = offerJson.optString("senderPlatform").ifBlank { "SynoConnect" },
                fileName = fileName,
                fileSize = fileSize,
                sha256 = offerJson.optString("sha256"),
                remoteIp = sock.inetAddress.hostAddress.orEmpty(),
                decision = decision,
            )
            if (!offer.sha256.matches(Regex("[0-9a-fA-F]{64}"))) {
                writeFrameJson(out, JSONObject().put("accepted", false).put("reason", "缺少有效的 SHA-256 校验值"))
                return
            }
            pendingOffer = offer
            onIncomingOfferChanged?.invoke(offer)
            val accepted = runCatching { decision.get(30, TimeUnit.SECONDS) }.getOrDefault(false)
            if (pendingOffer?.id == offer.id) {
                pendingOffer = null
                onIncomingOfferChanged?.invoke(null)
            }
            if (!accepted) {
                writeFrameJson(out, JSONObject().put("accepted", false).put("reason", "对方已拒绝接收"))
                return
            }

            writeFrameJson(out, JSONObject().put("accepted", true))
            val tempFile = File(ctx.cacheDir, "share_${UUID.randomUUID()}.part")
            val digest = MessageDigest.getInstance("SHA-256")
            var remaining = fileSize
            val buf = ByteArray(65536)
            try {
                FileOutputStream(tempFile).use { fos ->
                    while (remaining > 0) {
                        val n = input.read(buf, 0, minOf(buf.size.toLong(), remaining).toInt())
                        if (n <= 0) throw EOFException("传输中断")
                        fos.write(buf, 0, n)
                        digest.update(buf, 0, n)
                        remaining -= n
                    }
                }
                val actualSha = digest.digest().joinToString("") { "%02x".format(it) }
                if (!actualSha.equals(offer.sha256, ignoreCase = true)) {
                    tempFile.delete()
                    writeFrameJson(out, JSONObject().put("saved", false).put("message", "文件 SHA-256 校验失败"))
                    return
                }
                saveToDownloads(ctx, fileName, tempFile)
                tempFile.delete()
                writeFrameJson(out, JSONObject().put("saved", true).put("message", "已保存"))
                onFileSaved?.invoke(fileName)
            } catch (e: Exception) {
                tempFile.delete()
                runCatching { writeFrameJson(out, JSONObject().put("saved", false).put("message", e.message ?: "保存失败")) }
            }
        }
    }

    private fun saveToDownloads(ctx: Context, fileName: String, src: File) {
        val safeName = fileName.replace(Regex("[\\\\/:*?\"<>|]"), "_").ifBlank { "shared_file.bin" }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/SynoConnect")
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val resolver = ctx.contentResolver
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: error("无法创建下载文件")
            try {
                resolver.openOutputStream(uri)?.use { out -> src.inputStream().use { it.copyTo(out) } }
                    ?: error("无法写入下载文件")
                values.clear()
                values.put(MediaStore.Downloads.IS_PENDING, 0)
                check(resolver.update(uri, values, null, null) > 0) { "无法提交下载文件" }
            } catch (failure: Exception) {
                runCatching { resolver.delete(uri, null, null) }
                throw failure
            }
        } else {
            @Suppress("DEPRECATION")
            val dir = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "SynoConnect")
            dir.mkdirs()
            var dst = File(dir, safeName)
            var suffix = 1
            while (!dst.createNewFile()) dst = File(dir, "${suffix++}_$safeName")
            try {
                src.inputStream().use { input -> FileOutputStream(dst).use { input.copyTo(it) } }
            } catch (failure: Exception) {
                dst.delete()
                throw failure
            }
        }
    }

    fun discoverPeers(ctx: Context, timeoutMs: Int = 1500): List<SynoSharePeer> {
        val selfId = deviceId(ctx)
        val selfName = InterconnectClient.phoneDisplayName(ctx)
        val peers = LinkedHashMap<String, SynoSharePeer>()
        val payload = JSONObject().apply {
            put("type", "SYNO_SHARE_DISC")
            put("senderId", selfId)
            put("senderName", selfName)
            put("platform", "Android")
            put("port", DEFAULT_PORT)
        }.toString().toByteArray(Charsets.UTF_8)

        DatagramSocket().use { sock ->
            sock.broadcast = true
            val targets = LinkedHashSet<InetAddress>()
            targets += InetAddress.getByName("255.255.255.255")
            runCatching {
                NetworkInterface.getNetworkInterfaces().toList().forEach { ni ->
                    if (!ni.isUp || ni.isLoopback) return@forEach
                    ni.interfaceAddresses.forEach { ia -> ia.broadcast?.let { targets += it } }
                }
            }
            targets.forEach { addr ->
                runCatching { sock.send(DatagramPacket(payload, payload.size, addr, DEFAULT_PORT)) }
            }
            val deadline = System.currentTimeMillis() + timeoutMs
            val buf = ByteArray(4096)
            while (System.currentTimeMillis() < deadline) {
                val rem = (deadline - System.currentTimeMillis()).toInt().coerceAtLeast(50)
                sock.soTimeout = rem
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    sock.receive(pkt)
                    val obj = JSONObject(String(pkt.data, 0, pkt.length, Charsets.UTF_8))
                    if (obj.optString("type") != "SYNO_SHARE_HERE") continue
                    val id = obj.optString("deviceId")
                    if (id.isBlank() || id == selfId) continue
                    peers[id] = SynoSharePeer(
                        deviceId = id,
                        deviceName = obj.optString("deviceName").ifBlank { pkt.address.hostAddress ?: id },
                        platform = obj.optString("platform").ifBlank { "SynoConnect" },
                        ip = pkt.address.hostAddress.orEmpty(),
                        port = obj.optInt("port", DEFAULT_PORT),
                    )
                } catch (_: Exception) {
                    break
                }
            }
        }
        return peers.values.toList()
    }

    fun sendUri(ctx: Context, peer: SynoSharePeer, uri: Uri, fileName: String, fileSize: Long): Pair<Boolean, String> {
        val resolver = ctx.contentResolver
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(65536)
        resolver.openInputStream(uri)?.use { input ->
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        } ?: return false to "无法读取所选文件"
        val sha256 = digest.digest().joinToString("") { "%02x".format(it) }

        return try {
            Socket().use { sock ->
                sock.tcpNoDelay = true
                sock.connect(InetSocketAddress(peer.ip, peer.port), 5000)
                sock.soTimeout = 45000
                val out = sock.getOutputStream()
                val input = sock.getInputStream()
                val offer = JSONObject().apply {
                    put("senderId", deviceId(ctx))
                    put("senderName", InterconnectClient.phoneDisplayName(ctx))
                    put("senderPlatform", "Android")
                    put("fileName", fileName)
                    put("fileSize", fileSize)
                    put("sha256", sha256)
                }
                writeFrameJson(out, offer)
                val reply = JSONObject(readFrameString(input, 16384))
                if (!reply.optBoolean("accepted", false)) {
                    return false to reply.optString("reason", "对方未接受")
                }
                resolver.openInputStream(uri)?.use { fileIn ->
                    while (true) {
                        val n = fileIn.read(buf)
                        if (n <= 0) break
                        out.write(buf, 0, n)
                    }
                } ?: return false to "文件读取中断"
                out.flush()
                val fin = JSONObject(readFrameString(input, 16384))
                if (fin.optBoolean("saved", false)) true to "已发送 $fileName"
                else false to fin.optString("message", "对方保存失败")
            }
        } catch (e: Exception) {
            false to (e.message ?: "发送失败")
        }
    }

    private fun readFrameString(input: InputStream, maxLen: Int): String {
        val lenBuf = ByteArray(4)
        var off = 0
        while (off < 4) {
            val n = input.read(lenBuf, off, 4 - off)
            if (n <= 0) throw EOFException("连接断开")
            off += n
        }
        val len = ByteBuffer.wrap(lenBuf).order(ByteOrder.BIG_ENDIAN).int
        require(len in 1..maxLen) { "帧长度非法: $len" }
        val data = ByteArray(len)
        off = 0
        while (off < len) {
            val n = input.read(data, off, len - off)
            if (n <= 0) throw EOFException("连接断开")
            off += n
        }
        return String(data, Charsets.UTF_8)
    }

    private fun writeFrameJson(out: java.io.OutputStream, obj: JSONObject) {
        val json = obj.toString().toByteArray(Charsets.UTF_8)
        val hdr = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(json.size).array()
        out.write(hdr)
        out.write(json)
        out.flush()
    }
}
