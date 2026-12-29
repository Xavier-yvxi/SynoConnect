package com.btproximity

import android.content.Context
import android.os.SystemClock
import java.io.BufferedInputStream
import java.io.BufferedWriter
import java.io.DataInputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * 手机 -> 电脑加密投屏与触控反控客户端（Root 低延迟直连模式）：
 * 复用 TCP 47824 设备互联加密信道（OP_MIRROR_STREAM = 9），
 * 通过 RootMirrorDaemon 采集画面并零延迟注入鼠标模拟触屏事件。
 *
 * 帧流水线：daemon stdout → 读线程 → [MirrorFrameQueue]（拥塞时丢帧到下一个关键帧 + 降码率）→ 发送线程（复用缓冲区 AES-GCM 加密）→ TCP。
 */
object RootMirrorClient {

    const val PKT_FRAME: Byte = 0x01
    const val PKT_STATUS: Byte = 0x02
    const val PKT_H264: Byte = 0x03
    const val PKT_TOUCH: Byte = 0x10
    const val PKT_KEY: Byte = 0x11
    const val PKT_SCROLL: Byte = 0x12
    const val PKT_TEXT: Byte = 0x13
    const val PKT_STOP: Byte = 0x1F

    /** 限制内核发送缓冲：默认自动调优可达数 MB，会在丢帧逻辑生效前积压数秒画面。 */
    private const val SOCKET_SEND_BUFFER_BYTES = 256 * 1024

    private val active = AtomicBoolean(false)
    private val sessionSeq = java.util.concurrent.atomic.AtomicLong(0L)
    @Volatile
    private var currentSocket: Socket? = null
    @Volatile
    private var currentDaemon: Process? = null
    @Volatile
    var isMirroring: Boolean = false
        private set
    @Volatile
    var lastStatus: String? = null
        private set

    private val stateListeners = CopyOnWriteArrayList<() -> Unit>()

    /** 注册投屏状态监听；调用方（Activity / Service）必须在销毁时 [removeStateListener]，避免泄漏。 */
    fun addStateListener(l: () -> Unit) {
        if (!stateListeners.contains(l)) stateListeners.add(l)
    }

    fun removeStateListener(l: () -> Unit) {
        stateListeners.remove(l)
    }

    private fun notifyStateChanged() {
        for (l in stateListeners) {
            try { l() } catch (_: Exception) {}
        }
    }

    private val rng = SecureRandom()

    fun stop() {
        sessionSeq.incrementAndGet()
        active.set(false)
        isMirroring = false
        try { currentSocket?.close() } catch (_: Exception) {}
        currentSocket = null
        currentDaemon?.let { child ->
            kotlin.concurrent.thread(isDaemon = true) {
                try { child.outputStream.close() } catch (_: Exception) {}
                try {
                    if (!child.waitFor(2, java.util.concurrent.TimeUnit.SECONDS)) child.destroyForcibly()
                } catch (_: Exception) {}
            }
        }
        currentDaemon = null
        notifyStateChanged()
    }

    private fun stopIfSession(token: Long) {
        if (sessionSeq.get() == token) {
            stop()
        }
    }

    fun startAsync(context: Context, host: String, onStatus: ((String) -> Unit)? = null) {
        val appCtx = context.applicationContext
        if (active.getAndSet(true)) {
            onStatus?.invoke("投屏会话已在运行中")
            return
        }
        val token = sessionSeq.incrementAndGet()
        Thread({
            try {
                runSession(appCtx, host, onStatus)
            } finally {
                stopIfSession(token)
            }
        }, "syno-mirror-client").apply {
            isDaemon = true
            start()
        }
    }

    private fun runSession(context: Context, host: String, onStatus: ((String) -> Unit)?) {
        val trimmed = host.trim()
        if (trimmed.isEmpty()) {
            reportStatus("未发现电脑 IP", onStatus)
            return
        }
        if (!KeyVault.isPaired(context)) {
            reportStatus("尚未配对电脑", onStatus)
            return
        }
        if (!RootHelper.isRootAvailable()) {
            reportStatus("需要 Root 权限才能启动免弹窗投屏与触控反控", onStatus)
            return
        }

        var sessionKey: ByteArray? = null
        try {
            Socket().use { socket ->
                currentSocket = socket
                socket.tcpNoDelay = true
                try { socket.sendBufferSize = SOCKET_SEND_BUFFER_BYTES } catch (_: Exception) {}
                socket.soTimeout = 10_000
                DirectWifi.bind(socket, trimmed)
                socket.connect(InetSocketAddress(trimmed, InterconnectClient.DEFAULT_PORT), 3500)

                val input = socket.getInputStream()
                val output = socket.getOutputStream()

                val hello = readExact(input, InterconnectClient.SERVER_HELLO_LEN)
                val challenge = hello.copyOfRange(0, BtpProtocol.CHALLENGE_LEN)
                val serverMac = hello.copyOfRange(BtpProtocol.CHALLENGE_LEN, InterconnectClient.SERVER_HELLO_LEN)
                if (!KeyVault.verifyInterconnectServerChallenge(context, challenge, serverMac)) {
                    reportStatus("电脑端设备互联身份验证失败", onStatus)
                    return
                }

                sessionKey = KeyVault.deriveInterconnectSessionKey(context, challenge)
                val sKey = sessionKey ?: run {
                    reportStatus("派生会话密钥失败", onStatus)
                    return
                }

                val iv = ByteArray(InterconnectClient.IV_LEN)
                val cipherAndTag = ByteArray(0)
                val op = InterconnectClient.OP_MIRROR_STREAM
                val reqMac = KeyVault.signInterconnectRequest(context, challenge, op, iv, cipherAndTag) ?: run {
                    reportStatus("签名投屏请求失败", onStatus)
                    return
                }

                val reqBuf = ByteBuffer.allocate(1 + InterconnectClient.IV_LEN + 4 + InterconnectClient.MAC_LEN)
                    .order(ByteOrder.BIG_ENDIAN)
                reqBuf.put(op)
                reqBuf.put(iv)
                reqBuf.putInt(0)
                reqBuf.put(reqMac)
                output.write(reqBuf.array())
                output.flush()

                val rspHdr = readExact(input, 1 + InterconnectClient.IV_LEN + 4)
                val rspBuf = ByteBuffer.wrap(rspHdr).order(ByteOrder.BIG_ENDIAN)
                val status = rspBuf.get()
                val rspIv = ByteArray(InterconnectClient.IV_LEN).also { rspBuf.get(it) }
                val rspLen = rspBuf.getInt()
                if (rspLen < 0 || rspLen > InterconnectClient.MAX_PAYLOAD_BYTES) {
                    reportStatus("电脑端返回非法长度", onStatus)
                    return
                }
                val rspCipher = if (rspLen > 0) readExact(input, rspLen) else ByteArray(0)
                val rspMac = readExact(input, InterconnectClient.MAC_LEN)
                if (!KeyVault.verifyInterconnectResponse(context, challenge, status, rspIv, rspCipher, rspMac) ||
                    status != InterconnectClient.STATUS_OK
                ) {
                    reportStatus("电脑端未开启投屏接收窗口", onStatus)
                    return
                }

                // 进入全双工加密投屏流模式
                socket.soTimeout = 0
                val apkPath = context.packageCodePath.replace("'", "'\\''")
                // stderr 丢弃：从不读取的 stderr 管道写满（约 64KB）后会阻塞 daemon，导致画面冻结
                val proc = ProcessBuilder(
                    "su", "-c",
                    "CLASSPATH='$apkPath' app_process /system/bin com.btproximity.RootMirrorDaemon 2>/dev/null"
                ).start()
                currentDaemon = proc
                try { proc.errorStream.close() } catch (_: Exception) {}
                isMirroring = true
                notifyStateChanged()
                reportStatus("已连接电脑，正在投屏与接收触控…", onStatus)

                val daemonOut = DataInputStream(BufferedInputStream(proc.inputStream, 262144))
                val daemonIn = BufferedWriter(OutputStreamWriter(proc.outputStream, Charsets.UTF_8))

                val curW = AtomicInteger(1080)
                val curH = AtomicInteger(2400)
                val queue = MirrorFrameQueue()
                val bitrate = MirrorBitrateController()

                fun sendDaemonCommand(cmd: String) {
                    try {
                        synchronized(daemonIn) {
                            daemonIn.write(cmd)
                            daemonIn.write("\n")
                            daemonIn.flush()
                        }
                    } catch (_: Exception) {
                    }
                }

                // 线程 1：接收电脑端鼠标模拟触屏 / 按键指令 -> 写入 RootMirrorDaemon stdin
                val rxThread = Thread({
                    try {
                        val rxCipher = Cipher.getInstance("AES/GCM/NoPadding")
                        val rxKey = SecretKeySpec(sKey.copyOf(), "AES")
                        while (active.get() && !socket.isClosed) {
                            val hdr = readExact(input, 5)
                            val hbb = ByteBuffer.wrap(hdr).order(ByteOrder.BIG_ENDIAN)
                            val pktType = hbb.get()
                            val cipherLen = hbb.int
                            if (cipherLen < InterconnectClient.TAG_LEN || cipherLen > 1024 * 1024) break
                            val pktIv = readExact(input, InterconnectClient.IV_LEN)
                            val pktCipher = readExact(input, cipherLen)

                            rxCipher.init(Cipher.DECRYPT_MODE, rxKey, GCMParameterSpec(128, pktIv))
                            val plain = rxCipher.doFinal(pktCipher)

                            when (pktType) {
                                PKT_TOUCH -> {
                                    if (plain.size >= 9) {
                                        val pbb = ByteBuffer.wrap(plain).order(ByteOrder.BIG_ENDIAN)
                                        val act = pbb.get().toInt() and 0xFF
                                        val nx = pbb.float.coerceIn(0f, 1f)
                                        val ny = pbb.float.coerceIn(0f, 1f)
                                        sendDaemonCommand("T $act ${nx * curW.get()} ${ny * curH.get()}")
                                    }
                                }
                                PKT_SCROLL -> {
                                    if (plain.size >= 12) {
                                        val pbb = ByteBuffer.wrap(plain).order(ByteOrder.BIG_ENDIAN)
                                        val nx = pbb.float.coerceIn(0f, 1f)
                                        val ny = pbb.float.coerceIn(0f, 1f)
                                        val dy = pbb.float
                                        sendDaemonCommand("S ${nx * curW.get()} ${ny * curH.get()} $dy")
                                    }
                                }
                                PKT_KEY -> {
                                    if (plain.size >= 4) {
                                        val code = ByteBuffer.wrap(plain).order(ByteOrder.BIG_ENDIAN).int
                                        sendDaemonCommand("K $code")
                                    }
                                }
                                0x14.toByte() -> {
                                    val code = plain.singleOrNull()?.toInt() ?: continue
                                    if (code in 32..126) sendDaemonCommand("C $code")
                                }
                                0x15.toByte() -> {
                                    if (plain.size != 8) continue
                                    val now = SystemClock.elapsedRealtime()
                                    val echo = ("RTT:" + ByteBuffer.wrap(plain).long).toByteArray()
                                    queue.offer(MirrorFrameQueue.Frame(MirrorKinds.STATUS, 1, 1, echo, echo.size, now), now)
                                }
                                0x16.toByte() -> {
                                    val mode = plain.singleOrNull()?.toInt() ?: continue
                                    if (mode in 0..1) sendDaemonCommand("D $mode")
                                }
                                PKT_TEXT -> {
                                    if (plain.isEmpty() || plain.size > 65536) continue
                                    val txt = String(plain, Charsets.UTF_8)
                                    val done = java.util.concurrent.CountDownLatch(1)
                                    val ok = java.util.concurrent.atomic.AtomicBoolean()
                                    val deadline = SystemClock.elapsedRealtime() + 750
                                    android.os.Handler(android.os.Looper.getMainLooper()).post {
                                        try {
                                            if (currentDaemon !== proc || !active.get() || SystemClock.elapsedRealtime() >= deadline) return@post
                                            val cm = context.getSystemService(android.content.ClipboardManager::class.java)
                                            val clip = android.content.ClipData.newPlainText("syno_input", txt)
                                            if (android.os.Build.VERSION.SDK_INT >= 33)
                                                clip.description.extras = android.os.PersistableBundle().apply {
                                                    putBoolean(android.content.ClipDescription.EXTRA_IS_SENSITIVE, true)
                                                }
                                            cm.setPrimaryClip(clip)
                                            ok.set(true)
                                        } catch (_: Exception) {
                                        } finally { done.countDown() }
                                    }
                                    if (done.await(800, java.util.concurrent.TimeUnit.MILLISECONDS) && ok.get())
                                        sendDaemonCommand("K 279")
                                    else {
                                        val now = SystemClock.elapsedRealtime()
                                        val error = "手机无法写入剪贴板，已取消粘贴".toByteArray()
                                        queue.offer(MirrorFrameQueue.Frame(MirrorKinds.STATUS, 1, 1, error, error.size, now), now)
                                    }
                                }
                                PKT_STOP -> {
                                    active.set(false)
                                    break
                                }
                            }
                        }
                    } catch (_: Exception) {
                    } finally {
                        active.set(false)
                        queue.close()
                        sendDaemonCommand("D 0")
                        sendDaemonCommand("Q")
                    }
                }, "syno-mirror-rx").apply {
                    isDaemon = true
                    start()
                }

                // 线程 2：从队列取帧 -> 复用缓冲区加密 -> 写 socket（阻塞只影响本线程，读线程据此判断拥塞丢帧）
                val txThread = Thread({
                    val sender = PacketSender(output, sKey.copyOf())
                    try {
                        while (active.get()) {
                            val f = queue.take() ?: break
                            when {
                                f.kind == MirrorKinds.STATUS -> sender.send(PKT_STATUS, null, f.data, f.length)
                                MirrorKinds.isH264(f.kind) -> sender.send(PKT_H264, f, f.data, f.length)
                                else -> sender.send(PKT_FRAME, f, f.data, f.length)
                            }
                        }
                    } catch (_: Exception) {
                    } finally {
                        sender.destroy()
                        active.set(false)
                        queue.close()
                        try { socket.close() } catch (_: Exception) {}
                    }
                }, "syno-mirror-tx").apply {
                    isDaemon = true
                    start()
                }

                // 主循环：读取 RootMirrorDaemon 帧 -> 入队（拥塞时丢帧并请求关键帧 / 降码率）
                try {
                    while (active.get() && !socket.isClosed) {
                        val kind = daemonOut.readByte()
                        val origW = daemonOut.readInt()
                        val origH = daemonOut.readInt()
                        val dataLen = daemonOut.readInt()
                        if (origW <= 0 || origH <= 0 || dataLen <= 0 || dataLen > 8 * 1024 * 1024) break
                        if (kind != MirrorKinds.STATUS) {
                            curW.set(origW)
                            curH.set(origH)
                        }
                        val payload = ByteArray(dataLen)
                        daemonOut.readFully(payload)

                        val now = SystemClock.elapsedRealtime()
                        if (kind == MirrorKinds.STATUS) {
                            reportStatus(String(payload, Charsets.UTF_8), onStatus)
                        }
                        val res = queue.offer(MirrorFrameQueue.Frame(kind, origW, origH, payload, dataLen, now), now)
                        if (res.congested) {
                            bitrate.onCongestion(now)?.let { sendDaemonCommand("B $it") }
                        } else {
                            bitrate.onTick(now)?.let { sendDaemonCommand("B $it") }
                        }
                        if (res.requestKeyFrame) sendDaemonCommand("I")
                    }
                } catch (_: Exception) {
                } finally {
                    active.set(false)
                    queue.close()
                    try { rxThread.interrupt() } catch (_: Exception) {}
                    try { txThread.join(1_000L) } catch (_: Exception) {}
                    if (queue.droppedFrames > 0) {
                        reportStatus("投屏已结束（网络拥塞时丢弃 ${queue.droppedFrames} 帧以保持低延迟）", onStatus)
                    } else {
                        reportStatus("投屏已结束", onStatus)
                    }
                }
            }
        } catch (e: Exception) {
            reportStatus("投屏连接失败: ${e.message}", onStatus)
        } finally {
            sessionKey?.fill(0)
        }
    }

    /**
     * 复用输出缓冲区的加密发包器：包格式 [type 1][cipherLen 4 BE][iv 12][AES-GCM(w 4 | h 4 | payload) + tag 16]。
     * 旧实现每帧分配 4 份帧大小的数组（payload、明文拼接、密文、ByteBuffer 包），120 FPS 下造成大量 GC 抖动。
     */
    private class PacketSender(private val output: OutputStream, private val keyBytes: ByteArray) {
        private val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        private val key = SecretKeySpec(keyBytes, "AES")
        private val iv = ByteArray(InterconnectClient.IV_LEN)
        private val dims = ByteArray(8)
        private var out = ByteArray(64 * 1024)

        fun send(type: Byte, dimsFrom: MirrorFrameQueue.Frame?, payload: ByteArray, len: Int) {
            val plainLen = (if (dimsFrom != null) 8 else 0) + len
            val cipherLen = plainLen + InterconnectClient.TAG_LEN
            val headerLen = 1 + 4 + InterconnectClient.IV_LEN
            val total = headerLen + cipherLen
            if (out.size < total) out = ByteArray(total + total / 4)

            rng.nextBytes(iv)
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
            var off = headerLen
            if (dimsFrom != null) {
                putInt(dims, 0, dimsFrom.width)
                putInt(dims, 4, dimsFrom.height)
                off += cipher.update(dims, 0, 8, out, off)
            }
            off += cipher.doFinal(payload, 0, len, out, off)
            val written = off - headerLen
            check(written == cipherLen) { "GCM 输出长度异常" }

            out[0] = type
            putInt(out, 1, cipherLen)
            System.arraycopy(iv, 0, out, 5, iv.size)
            output.write(out, 0, total)
            output.flush()
        }

        fun destroy() {
            keyBytes.fill(0)
        }

        private fun putInt(b: ByteArray, o: Int, v: Int) {
            b[o] = (v ushr 24).toByte()
            b[o + 1] = (v ushr 16).toByte()
            b[o + 2] = (v ushr 8).toByte()
            b[o + 3] = v.toByte()
        }
    }

    private fun reportStatus(msg: String, onStatus: ((String) -> Unit)?) {
        lastStatus = msg
        onStatus?.invoke(msg)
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
