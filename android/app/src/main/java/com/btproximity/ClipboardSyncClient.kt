package com.btproximity

import android.content.Context
import com.btproximity.KeyVault.manualPcIp
import com.btproximity.KeyVault.lastSeenPcClipboardSeq
import java.io.EOFException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class ClipboardSyncResult(
    val ok: Boolean,
    val hasRemoteText: Boolean = false,
    val remoteText: String? = null,
    val pcSeq: Long = 0L,
    val message: String? = null,
    val pending: Boolean = false,
)

object ClipboardSyncClient {
    const val DEFAULT_PORT = 47823
    const val DEFAULT_TIMEOUT_MS = 5000
    const val MAC_LEN = 32
    const val IV_LEN = 12
    const val TAG_LEN = 16
    const val SERVER_HELLO_LEN = BtpProtocol.CHALLENGE_LEN + MAC_LEN // 57
    const val MAX_TEXT_BYTES = 256 * 1024

    const val OP_PUSH_AND_PULL: Byte = 1
    const val OP_PULL_ONLY: Byte = 2

    const val STATUS_OK: Byte = 0
    const val STATUS_NO_CHANGE: Byte = 1
    const val STATUS_REJECTED: Byte = 2
    const val STATUS_ERROR: Byte = 3
    const val STATUS_PENDING: Byte = 4

    private val SERVER_LABEL = "BTP1-CLIP-SRV".toByteArray(Charsets.US_ASCII)
    private val ENC_LABEL = "BTP1-CLIP-ENC".toByteArray(Charsets.US_ASCII)
    private val REQ_MAC_LABEL = "BTP1-CLIP-MAC".toByteArray(Charsets.US_ASCII)
    private val RSP_MAC_LABEL = "BTP1-CLIP-RSP".toByteArray(Charsets.US_ASCII)
    private val rng = SecureRandom()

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

    fun buildRequestMacInput(
        pcId: ByteArray,
        challenge: ByteArray,
        op: Byte,
        lastSeenPcSeq: Long,
        iv: ByteArray,
        cipherAndTag: ByteArray,
    ): ByteArray {
        val buf = ByteBuffer.allocate(
            REQ_MAC_LABEL.size + pcId.size + challenge.size + 1 + 8 + iv.size + 4 + cipherAndTag.size
        ).order(ByteOrder.BIG_ENDIAN)
        buf.put(REQ_MAC_LABEL)
        buf.put(pcId)
        buf.put(challenge)
        buf.put(op)
        buf.putLong(lastSeenPcSeq)
        buf.put(iv)
        buf.putInt(cipherAndTag.size)
        buf.put(cipherAndTag)
        return buf.array()
    }

    fun buildResponseMacInput(
        pcId: ByteArray,
        challenge: ByteArray,
        status: Byte,
        pcSeq: Long,
        iv: ByteArray,
        cipherAndTag: ByteArray,
    ): ByteArray {
        val buf = ByteBuffer.allocate(
            RSP_MAC_LABEL.size + pcId.size + challenge.size + 1 + 8 + iv.size + 4 + cipherAndTag.size
        ).order(ByteOrder.BIG_ENDIAN)
        buf.put(RSP_MAC_LABEL)
        buf.put(pcId)
        buf.put(challenge)
        buf.put(status)
        buf.putLong(pcSeq)
        buf.put(iv)
        buf.putInt(cipherAndTag.size)
        buf.put(cipherAndTag)
        return buf.array()
    }

    fun sync(
        context: Context,
        host: String,
        op: Byte,
        textToPush: String?,
        lastSeenPcSeq: Long,
        port: Int = DEFAULT_PORT,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
    ): ClipboardSyncResult {
        val initialHost = host.trim().ifEmpty { KeyVault.discoverPcIpThrottled(context).orEmpty() }
        val first = syncOnce(context, initialHost, op, textToPush, lastSeenPcSeq, port, timeoutMs)
        if (first.ok && initialHost.isNotBlank()) {
            KeyVault.recordAuthenticatedPcIp(context, initialHost)
        }
        if (context.manualPcIp == null && !first.ok && first.message != null &&
            (first.message.contains("超时") || first.message.contains("失败") || first.message.contains("未发现"))
        ) {
            val discovered = KeyVault.discoverPcIpThrottled(context)
            if (!discovered.isNullOrBlank() && discovered != initialHost) {
                val second = syncOnce(context, discovered, op, textToPush, lastSeenPcSeq, port, timeoutMs)
                if (second.ok) {
                    KeyVault.recordAuthenticatedPcIp(context, discovered)
                }
                return second
            }
        }
        return first
    }

    private fun syncOnce(
        context: Context,
        host: String,
        op: Byte,
        textToPush: String?,
        lastSeenPcSeq: Long,
        port: Int = DEFAULT_PORT,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
    ): ClipboardSyncResult {
        val trimmedHost = host.trim()
        if (trimmedHost.isEmpty()) return ClipboardSyncResult(ok = false, message = "未发现电脑 IP")
        if (port !in 1..65535) return ClipboardSyncResult(ok = false, message = "无效端口: $port")
        if (!KeyVault.isPaired(context)) return ClipboardSyncResult(ok = false, message = "尚未配对")

        var sessionKey: ByteArray? = null
        return try {
            Socket().use { socket ->
                socket.tcpNoDelay = true
                socket.soTimeout = timeoutMs
                DirectWifi.bind(socket, trimmedHost)
                socket.connect(InetSocketAddress(trimmedHost, port), timeoutMs)
                val input = socket.getInputStream()
                val output = socket.getOutputStream()

                // 1. 读 ServerHello
                val hello = readExact(input, SERVER_HELLO_LEN)
                val challenge = hello.copyOfRange(0, BtpProtocol.CHALLENGE_LEN)
                val serverMac = hello.copyOfRange(BtpProtocol.CHALLENGE_LEN, SERVER_HELLO_LEN)
                if (!KeyVault.verifyClipboardServerChallenge(context, challenge, serverMac)) {
                    return ClipboardSyncResult(ok = false, message = "电脑端剪贴板服务身份验证失败")
                }

                // 2. 派生会话 AES-256 密钥
                sessionKey = KeyVault.deriveClipboardSessionKey(context, challenge)
                    ?: return ClipboardSyncResult(ok = false, message = "无法派生剪贴板会话密钥")

                // 3. 加密待推送文本（若有）
                val iv = ByteArray(IV_LEN)
                var cipherAndTag = ByteArray(0)
                if (op == OP_PUSH_AND_PULL && !textToPush.isNullOrEmpty()) {
                    val plain = textToPush.toByteArray(Charsets.UTF_8)
                    if (plain.size > MAX_TEXT_BYTES) {
                        return ClipboardSyncResult(ok = false, message = "剪贴板文本过大（超过 256KB）")
                    }
                    rng.nextBytes(iv)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, iv))
                    cipherAndTag = cipher.doFinal(plain)
                }

                val reqMac = KeyVault.signClipboardRequest(context, challenge, op, lastSeenPcSeq, iv, cipherAndTag)
                    ?: return ClipboardSyncResult(ok = false, message = "签名剪贴板请求失败")

                val reqBuf = ByteBuffer.allocate(1 + 8 + IV_LEN + 4 + cipherAndTag.size + MAC_LEN)
                    .order(ByteOrder.BIG_ENDIAN)
                reqBuf.put(op)
                reqBuf.putLong(lastSeenPcSeq)
                reqBuf.put(iv)
                reqBuf.putInt(cipherAndTag.size)
                reqBuf.put(cipherAndTag)
                reqBuf.put(reqMac)
                output.write(reqBuf.array())
                output.flush()

                // 4. 读响应头 status(1) | pcSeq(8) | iv(12) | cipherLen(4)
                val rspHdr = readExact(input, 1 + 8 + IV_LEN + 4)
                val rspBuf = ByteBuffer.wrap(rspHdr).order(ByteOrder.BIG_ENDIAN)
                val status = rspBuf.get()
                val pcSeq = rspBuf.getLong()
                val rspIv = ByteArray(IV_LEN).also { rspBuf.get(it) }
                val rspCipherLen = rspBuf.getInt()
                if (rspCipherLen < 0 || rspCipherLen > MAX_TEXT_BYTES + TAG_LEN) {
                    return ClipboardSyncResult(ok = false, message = "电脑端返回非法密文长度")
                }

                val rspCipher = if (rspCipherLen > 0) readExact(input, rspCipherLen) else ByteArray(0)
                val rspMac = readExact(input, MAC_LEN)
                if (!KeyVault.verifyClipboardResponse(context, challenge, status, pcSeq, rspIv, rspCipher, rspMac)) {
                    return ClipboardSyncResult(ok = false, message = "电脑端剪贴板响应签名校验失败")
                }

                if (status == STATUS_OK && rspCipher.size >= TAG_LEN) {
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, rspIv))
                    val plain = cipher.doFinal(rspCipher)
                    val remoteText = String(plain, Charsets.UTF_8)
                    ClipboardSyncResult(
                        ok = true,
                        hasRemoteText = true,
                        remoteText = remoteText,
                        pcSeq = pcSeq,
                        message = "已从电脑同步最新剪贴板",
                    )
                } else if (status == STATUS_NO_CHANGE || status == STATUS_OK) {
                    ClipboardSyncResult(
                        ok = true,
                        hasRemoteText = false,
                        pcSeq = pcSeq,
                        message = if (op == OP_PUSH_AND_PULL && !textToPush.isNullOrEmpty()) "已推送到电脑剪贴板" else "电脑剪贴板无更新",
                    )
                } else if (status == STATUS_PENDING) {
                    ClipboardSyncResult(
                        ok = true,
                        hasRemoteText = false,
                        pcSeq = pcSeq,
                        message = "电脑端正在写入剪贴板，结果待确认",
                        pending = true,
                    )
                } else {
                    ClipboardSyncResult(
                        ok = false,
                        hasRemoteText = false,
                        pcSeq = pcSeq,
                        message = if (status == STATUS_REJECTED) "电脑端拒绝本次剪贴板同步" else "电脑端写入剪贴板失败，稍后将重试",
                    )
                }
            }
        } catch (_: SocketTimeoutException) {
            ClipboardSyncResult(ok = false, message = "连接电脑剪贴板服务超时（请确认桌面端 SynoConnect 已打开）")
        } catch (e: Exception) {
            ClipboardSyncResult(ok = false, message = "剪贴板同步失败: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            sessionKey?.fill(0)
        }
    }

    enum class ApplyRemoteStatus { APPLIED, PENDING, FAILED }

    data class RemoteApplyOpState(
        val opId: Long,
        val pcSeq: Long,
        val remoteText: String,
        @Volatile var status: ApplyRemoteStatus = ApplyRemoteStatus.PENDING,
    )

    data class SyncAndApplyResult(
        val syncResult: ClipboardSyncResult,
        val appliedRemote: Boolean = false,
        val applyPending: Boolean = false,
        val applyOpId: Long = 0L,
        val droppedStale: Boolean = false,
    )

    private val syncApplyLock = Any()
    private val lateApplyExecutor = java.util.concurrent.Executors.newSingleThreadExecutor()
    private val nextApplyOpId = java.util.concurrent.atomic.AtomicLong(0L)
    private val latestApplyOpId = java.util.concurrent.atomic.AtomicLong(0L)
    private val applyOps = LinkedHashMap<Long, RemoteApplyOpState>()
    @Volatile
    private var inFlightApplyOp: RemoteApplyOpState? = null

    internal fun sessionOf(seq: Long): Long = if (seq <= 0L) 0L else (seq ushr 24)
    internal fun counterOf(seq: Long): Long = if (seq <= 0L) 0L else (seq and 0xFF_FFFFL)

    internal fun isRemoteSeqStale(remoteSeq: Long, lastSeenSeq: Long): Boolean {
        if (remoteSeq <= 0L) return true
        if (lastSeenSeq <= 0L) return false
        val rSess = sessionOf(remoteSeq)
        val lSess = sessionOf(lastSeenSeq)
        // 不同会话代次代表电脑端重启进入新会话，不能当成旧响应跳过
        if (rSess != lSess) return false
        return counterOf(remoteSeq) <= counterOf(lastSeenSeq)
    }

    fun queryApplyOpStatus(opId: Long): ApplyRemoteStatus? = synchronized(syncApplyLock) {
        applyOps[opId]?.status
    }

    /**
     * 串行化后台轮询、主界面手动同步与快捷磁贴同步：
     * 1. 在同一把锁内读取并更新 lastSeenPcClipboardSeq，防止并发交错；
     * 2. 支持电脑端「会话代次(高39位) + 会话内序号(低24位)」，电脑重启或时钟回拨均能自动识别新会话并重建游标；
     * 3. 主线程写入超时但已开始时返回 applyPending=true（结果待确认），并在实际完成后推进游标与回调状态。
     */
    fun syncAndApply(
        context: Context,
        host: String,
        op: Byte,
        textToPush: String? = null,
        timeoutMs: Int = DEFAULT_TIMEOUT_MS,
        writeTimeoutMs: Long = 800L,
        beforeWrite: ((String) -> Unit)? = null,
        onLateWriteFinished: ((Boolean, String) -> Unit)? = null,
    ): SyncAndApplyResult = synchronized(syncApplyLock) {
        val appCtx = context.applicationContext
        val lastSeen = appCtx.lastSeenPcClipboardSeq
        val res = sync(
            context = appCtx,
            host = host,
            op = op,
            textToPush = textToPush,
            lastSeenPcSeq = lastSeen,
            timeoutMs = timeoutMs,
        )
        if (!res.ok) {
            return@synchronized SyncAndApplyResult(syncResult = res)
        }
        if (!res.hasRemoteText || res.remoteText == null) {
            // 电脑重启后尚无新剪贴板（NoChange）但会话代次已变时，立即对齐到新会话起点游标
            if (!res.pending && res.pcSeq > 0L && sessionOf(res.pcSeq) != sessionOf(appCtx.lastSeenPcClipboardSeq)) {
                appCtx.lastSeenPcClipboardSeq = res.pcSeq
            }
            return@synchronized SyncAndApplyResult(syncResult = res)
        }
        if (isRemoteSeqStale(res.pcSeq, appCtx.lastSeenPcClipboardSeq)) {
            return@synchronized SyncAndApplyResult(
                syncResult = res.copy(hasRemoteText = false, remoteText = null, message = "电脑剪贴板无更新"),
                appliedRemote = false,
                droppedStale = true,
            )
        }
        val activeOp = inFlightApplyOp
        if (activeOp != null && activeOp.pcSeq == res.pcSeq && activeOp.remoteText == res.remoteText &&
            latestApplyOpId.get() == activeOp.opId) {
            when (activeOp.status) {
                ApplyRemoteStatus.APPLIED -> {
                    appCtx.lastSeenPcClipboardSeq = res.pcSeq
                    return@synchronized SyncAndApplyResult(res, appliedRemote = true, applyOpId = activeOp.opId)
                }
                ApplyRemoteStatus.PENDING -> return@synchronized SyncAndApplyResult(
                    syncResult = res.copy(pending = true, message = "正在写入手机剪贴板，结果待确认"),
                    applyPending = true,
                    applyOpId = activeOp.opId,
                )
                ApplyRemoteStatus.FAILED -> Unit
            }
        }
        val (status, opId) = applyRemoteTextWithStatus(
            context = appCtx,
            remoteText = res.remoteText,
            pcSeq = res.pcSeq,
            timeoutMs = writeTimeoutMs,
            beforeWrite = if (beforeWrite != null) ({ beforeWrite(res.remoteText) }) else null,
            onLateWriteFinished = onLateWriteFinished,
        )
        when (status) {
            ApplyRemoteStatus.APPLIED -> {
                appCtx.lastSeenPcClipboardSeq = res.pcSeq
                SyncAndApplyResult(syncResult = res, appliedRemote = true, applyOpId = opId)
            }
            ApplyRemoteStatus.PENDING -> {
                SyncAndApplyResult(
                    syncResult = res.copy(pending = true, message = "正在写入手机剪贴板，结果待确认"),
                    appliedRemote = false,
                    applyPending = true,
                    applyOpId = opId,
                )
            }
            ApplyRemoteStatus.FAILED -> {
                SyncAndApplyResult(syncResult = res, appliedRemote = false, applyOpId = opId)
            }
        }
    }

    fun applyRemoteTextOnMainThread(
        context: Context,
        remoteText: String,
        timeoutMs: Long = 800L,
        beforeWrite: (() -> Unit)? = null,
    ): Boolean {
        val (st, _) = applyRemoteTextWithStatus(context, remoteText, 0L, timeoutMs, beforeWrite, null)
        return st == ApplyRemoteStatus.APPLIED
    }

    private fun recordOpStateLocked(opState: RemoteApplyOpState) {
        applyOps[opState.opId] = opState
        while (applyOps.size > 32) {
            val oldest = applyOps.keys.firstOrNull() ?: break
            applyOps.remove(oldest)
        }
    }

    fun applyRemoteTextWithStatus(
        context: Context,
        remoteText: String,
        pcSeq: Long = 0L,
        timeoutMs: Long = 800L,
        beforeWrite: (() -> Unit)? = null,
        onLateWriteFinished: ((Boolean, String) -> Unit)? = null,
    ): Pair<ApplyRemoteStatus, Long> {
        val appCtx = context.applicationContext
        val opId = nextApplyOpId.incrementAndGet()
        val prevOpId = latestApplyOpId.getAndSet(opId)
        val opState = RemoteApplyOpState(opId = opId, pcSeq = pcSeq, remoteText = remoteText)
        synchronized(syncApplyLock) { recordOpStateLocked(opState) }

        val looper = android.os.Looper.getMainLooper()
        if (android.os.Looper.myLooper() == looper) {
            val ok = try {
                if (latestApplyOpId.get() != opId) false
                else {
                    val cm = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
                    if (cm == null) false
                    else {
                        beforeWrite?.invoke()
                        cm.setPrimaryClip(android.content.ClipData.newPlainText("SynoConnect", remoteText))
                        true
                    }
                }
            } catch (_: Exception) {
                false
            }
            opState.status = if (ok) ApplyRemoteStatus.APPLIED else ApplyRemoteStatus.FAILED
            return opState.status to opId
        }

        val state = java.util.concurrent.atomic.AtomicInteger(0) // 0=pending, 1=running, 2=cancelled
        val returnedAsPending = java.util.concurrent.atomic.AtomicBoolean(false)
        val latch = java.util.concurrent.CountDownLatch(1)
        var writeOk = false
        val mainHandler = android.os.Handler(looper)
        val runnable = Runnable {
            if (!state.compareAndSet(0, 1) || latestApplyOpId.get() != opId) {
                opState.status = ApplyRemoteStatus.FAILED
                latch.countDown()
                return@Runnable
            }
            try {
                val cm = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
                if (cm != null) {
                    beforeWrite?.invoke()
                    cm.setPrimaryClip(android.content.ClipData.newPlainText("SynoConnect", remoteText))
                    writeOk = true
                }
            } catch (_: Exception) {
            } finally {
                opState.status = if (writeOk) ApplyRemoteStatus.APPLIED else ApplyRemoteStatus.FAILED
                latch.countDown()
                if (returnedAsPending.get()) {
                    lateApplyExecutor.execute {
                        synchronized(syncApplyLock) {
                            if (inFlightApplyOp?.opId == opId) inFlightApplyOp = null
                            if (writeOk && pcSeq > 0L && latestApplyOpId.get() == opId &&
                                !isRemoteSeqStale(pcSeq, appCtx.lastSeenPcClipboardSeq)
                            ) {
                                appCtx.lastSeenPcClipboardSeq = pcSeq
                            }
                        }
                        if (onLateWriteFinished != null) {
                            mainHandler.post {
                                if (latestApplyOpId.get() == opId) onLateWriteFinished(writeOk, remoteText)
                            }
                        }
                    }
                }
            }
        }
        if (!mainHandler.post(runnable)) {
            latestApplyOpId.compareAndSet(opId, prevOpId)
            opState.status = ApplyRemoteStatus.FAILED
            return ApplyRemoteStatus.FAILED to opId
        }
        var finished = try {
            latch.await(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            false
        }
        if (!finished) {
            if (state.compareAndSet(0, 2)) {
                latestApplyOpId.compareAndSet(opId, prevOpId)
                mainHandler.removeCallbacks(runnable)
                opState.status = ApplyRemoteStatus.FAILED
                return ApplyRemoteStatus.FAILED to opId
            }
            // 已开始在主线程执行：再短等 400 ms；若仍未完成则返回 PENDING（结果待确认），绝不先报失败后写入
            finished = try {
                latch.await(400L, java.util.concurrent.TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                false
            }
            if (!finished) {
                inFlightApplyOp = opState
                returnedAsPending.set(true)
                // 若恰好在设置标记瞬间已完成，立即收敛最终状态
                if (latch.count == 0L) {
                    inFlightApplyOp = null
                    return (if (writeOk) ApplyRemoteStatus.APPLIED else ApplyRemoteStatus.FAILED) to opId
                }
                return ApplyRemoteStatus.PENDING to opId
            }
        }
        return (if (finished && writeOk) ApplyRemoteStatus.APPLIED else ApplyRemoteStatus.FAILED) to opId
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
