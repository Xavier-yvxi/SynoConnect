package com.btproximity

/**
 * 投屏流水线的纯 Kotlin 组件（不依赖 Android API，可在 JVM 单测中验证）：
 * - [MirrorKinds]：RootMirrorDaemon stdout → RootMirrorClient 之间的内部帧类型；
 * - [AnnexBAccessUnitSplitter]：把 screenrecord 输出的 H.264 Annex-B 字节流切成「参数集 + 帧」单元；
 * - [MirrorFrameQueue]：发送队列 + 拥塞丢帧（丢到下一个关键帧）策略，避免网络变慢时延迟无限累积；
 * - [MirrorBitrateController]：拥塞时降码率、稳定后逐步恢复。
 */
internal object MirrorQuality {
    fun jpeg(bps: Int) = 40 + (bps.coerceIn(2_000_000, 10_000_000) - 2_000_000) / 200_000
}

internal object MirrorKinds {
    const val JPEG: Byte = 1
    const val STATUS: Byte = 2
    /** H.264 数据，来源不支持按需请求关键帧（screenrecord 回退路径），客户端不会对其丢帧。 */
    const val H264: Byte = 3
    /** H.264 关键帧（已在前面拼接 SPS/PPS），来源支持按需请求关键帧（MediaCodec 路径）。 */
    const val H264_KEY: Byte = 4
    /** H.264 非关键帧，来源支持按需请求关键帧（MediaCodec 路径），拥塞时可丢弃到下一个关键帧。 */
    const val H264_DELTA: Byte = 5

    fun isH264(kind: Byte): Boolean = kind == H264 || kind == H264_KEY || kind == H264_DELTA
}

/**
 * H.264 Annex-B 访问单元切分器。
 *
 * 遇到起始码（00 00 01 或 00 00 00 01）时结束上一个 NAL；只有当结束的 NAL 是 VCL（类型 1..5，即图像条带）时
 * 才输出一个单元，单元包含它前面累积的 SPS(7)/PPS(8)/SEI(6)/AUD(9) 等非 VCL NAL。
 * 这样 SPS/PPS 会与随后的 IDR 合并为一个包发送。
 *
 * 旧实现在发现缓冲区首个 NAL 是 SPS 后就再也不会输出（一直判断首个 NAL 类型），
 * 导致 screenrecord 回退路径永远收不到帧，1.6s 后被看门狗杀掉并回退到慢速 JPEG。
 */
internal class AnnexBAccessUnitSplitter(
    private val maxBufferBytes: Int = 8 * 1024 * 1024,
    private val onUnit: (data: ByteArray, offset: Int, length: Int, isKey: Boolean) -> Unit,
) {
    private var buf = ByteArray(256 * 1024)
    private var len = 0
    private var scanPos = 0
    private var unitStart = -1
    private var nalHdrPos = -1
    private var unitHasKey = false

    fun feed(data: ByteArray, off: Int, n: Int) {
        if (n <= 0) return
        ensureCapacity(len + n)
        System.arraycopy(data, off, buf, len, n)
        len += n
        var i = maxOf(scanPos, 2)
        while (i < len) {
            if (buf[i] == ONE && buf[i - 1] == ZERO && buf[i - 2] == ZERO) {
                val sc = if (i >= 3 && buf[i - 3] == ZERO) i - 3 else i - 2
                onStartCode(sc, i + 1)
            }
            i++
        }
        scanPos = len
        compact()
        if (len > maxBufferBytes) reset()
    }

    fun reset() {
        len = 0
        scanPos = 0
        unitStart = -1
        nalHdrPos = -1
        unitHasKey = false
    }

    private fun onStartCode(sc: Int, hdr: Int) {
        if (nalHdrPos in 0 until sc && unitStart in 0 until sc) {
            val type = buf[nalHdrPos].toInt() and 0x1F
            if (type == NAL_IDR || type == NAL_SPS) unitHasKey = true
            if (type in 1..5) {
                onUnit(buf, unitStart, sc - unitStart, unitHasKey)
                unitStart = sc
                unitHasKey = false
            }
        }
        if (unitStart < 0) unitStart = sc
        nalHdrPos = hdr
    }

    private fun compact() {
        val keepFrom = when {
            unitStart > 0 -> unitStart
            unitStart < 0 && len > 3 -> len - 3
            else -> 0
        }
        if (keepFrom <= 0) return
        System.arraycopy(buf, keepFrom, buf, 0, len - keepFrom)
        len -= keepFrom
        scanPos -= keepFrom
        if (unitStart >= 0) unitStart -= keepFrom
        if (nalHdrPos >= 0) nalHdrPos -= keepFrom
    }

    private fun ensureCapacity(cap: Int) {
        if (cap <= buf.size) return
        var n = buf.size
        while (n < cap) n *= 2
        buf = buf.copyOf(n)
    }

    private companion object {
        const val ZERO: Byte = 0
        const val ONE: Byte = 1
        const val NAL_IDR = 5
        const val NAL_SPS = 7
    }
}

/**
 * RootMirrorClient 的发送队列：读线程（daemon stdout）入队，发送线程（加密 + TCP）出队。
 *
 * 旧实现读一帧、加密、阻塞写 socket，完全串行：Wi-Fi 稍慢时 daemon 管道和 socket 缓冲区被填满，
 * 编码器输出被阻塞，延迟持续累积（画面“越来越慢 / 卡顿后快进”）。
 * 这里在队列积压超过阈值时丢弃所有排队的视频帧，并要求编码器立刻出一个关键帧，
 * 在关键帧到来前丢弃后续非关键帧，从而把端到端延迟限制在阈值内。
 */
internal class MirrorFrameQueue(
    private val maxQueuedFrames: Int = 8,
    private val maxQueuedBytes: Int = 2 * 1024 * 1024,
    private val maxFrameAgeMs: Long = 250L,
    private val keyRequestIntervalMs: Long = 1_000L,
) {
    class Frame(
        val kind: Byte,
        val width: Int,
        val height: Int,
        val data: ByteArray,
        val length: Int,
        val enqueuedAtMs: Long,
    )

    /** [offer] 的结果：是否需要向编码器请求关键帧、是否检测到拥塞。 */
    data class OfferResult(val requestKeyFrame: Boolean, val congested: Boolean)

    private val lock = Object()
    private val q = ArrayDeque<Frame>()
    private var queuedBytes = 0L
    private var closed = false
    private var lastKeyRequestMs = Long.MIN_VALUE / 2

    @Volatile
    var waitingForKey: Boolean = false
        private set

    @Volatile
    var droppedFrames: Long = 0L
        private set

    val size: Int
        get() = synchronized(lock) { q.size }

    fun offer(f: Frame, nowMs: Long): OfferResult = synchronized(lock) {
        if (closed) return NONE
        val result = when (f.kind) {
            MirrorKinds.STATUS -> {
                add(f)
                NONE
            }
            MirrorKinds.H264 -> {
                if (q.size >= 60 || isCongested(nowMs)) {
                    // 未区分关键帧/增量帧时，直接清空积压旧帧并请求新关键帧，避免逐帧丢弃破坏参考帧链
                    dropQueued { it.kind == MirrorKinds.H264 }
                    add(f)
                    if (nowMs - lastKeyRequestMs >= keyRequestIntervalMs) {
                        lastKeyRequestMs = nowMs
                        OfferResult(requestKeyFrame = true, congested = true)
                    } else {
                        OfferResult(requestKeyFrame = false, congested = true)
                    }
                } else {
                    add(f)
                    NONE
                }
            }
            MirrorKinds.JPEG -> {
                // JPEG 帧彼此独立：只保留最新一帧
                val replaced = q.any { it.kind == MirrorKinds.JPEG }
                dropQueued { it.kind == MirrorKinds.JPEG }
                add(f)
                if (replaced) OfferResult(requestKeyFrame = false, congested = true) else NONE
            }
            MirrorKinds.H264_KEY -> {
                waitingForKey = false
                if (isCongested(nowMs)) {
                    // 新关键帧可独立解码，排队的旧帧全部作废
                    dropQueued { it.kind == MirrorKinds.H264_KEY || it.kind == MirrorKinds.H264_DELTA }
                }
                add(f)
                NONE
            }
            MirrorKinds.H264_DELTA -> {
                if (waitingForKey) {
                    droppedFrames++
                    if (nowMs - lastKeyRequestMs >= keyRequestIntervalMs) {
                        lastKeyRequestMs = nowMs
                        OfferResult(requestKeyFrame = true, congested = false)
                    } else {
                        NONE
                    }
                } else if (isCongested(nowMs)) {
                    dropQueued { it.kind == MirrorKinds.H264_KEY || it.kind == MirrorKinds.H264_DELTA }
                    droppedFrames++
                    waitingForKey = true
                    lastKeyRequestMs = nowMs
                    OfferResult(requestKeyFrame = true, congested = true)
                } else {
                    add(f)
                    NONE
                }
            }
            else -> NONE
        }
        lock.notifyAll()
        result
    }

    /** 阻塞取下一帧；队列关闭后返回 null。 */
    fun take(): Frame? = synchronized(lock) {
        while (q.isEmpty() && !closed) {
            try {
                lock.wait()
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
        }
        if (closed) return null
        val f = q.removeFirst()
        queuedBytes -= f.length
        f
    }

    fun close() = synchronized(lock) {
        closed = true
        q.clear()
        queuedBytes = 0
        lock.notifyAll()
    }

    private fun isCongested(nowMs: Long): Boolean {
        if (q.size >= maxQueuedFrames || queuedBytes >= maxQueuedBytes) return true
        val oldestVideo = q.firstOrNull { it.kind != MirrorKinds.STATUS } ?: return false
        return nowMs - oldestVideo.enqueuedAtMs > maxFrameAgeMs
    }

    private fun add(f: Frame) {
        q.addLast(f)
        queuedBytes += f.length
    }

    private inline fun dropQueued(pred: (Frame) -> Boolean) {
        val it = q.iterator()
        while (it.hasNext()) {
            val f = it.next()
            if (pred(f)) {
                it.remove()
                queuedBytes -= f.length
                droppedFrames++
            }
        }
    }

    private companion object {
        val NONE = OfferResult(requestKeyFrame = false, congested = false)
    }
}

/** 拥塞时码率降为 70%（不低于 [minBps]）；连续 [recoverAfterMs] 无拥塞后每次 +[stepUpBps]，直到 [maxBps]。 */
internal class MirrorBitrateController(
    val maxBps: Int = 10_000_000,
    val minBps: Int = 2_000_000,
    private val recoverAfterMs: Long = 8_000L,
    private val stepUpBps: Int = 1_000_000,
) {
    var currentBps: Int = maxBps
        private set
    private var lastChangeMs = 0L
    private var lastCongestionMs = Long.MIN_VALUE / 2

    /** 返回新的码率（需要下发给编码器），无需变化返回 null。 */
    fun onCongestion(nowMs: Long): Int? {
        lastCongestionMs = nowMs
        // 同一次拥塞突发内只降一次
        if (nowMs - lastChangeMs < 500L && currentBps < maxBps) return null
        val next = (currentBps * 7L / 10L).toInt().coerceAtLeast(minBps)
        lastChangeMs = nowMs
        if (next == currentBps) return null
        currentBps = next
        return next
    }

    fun onTick(nowMs: Long): Int? {
        if (currentBps >= maxBps) return null
        if (nowMs - lastCongestionMs < recoverAfterMs || nowMs - lastChangeMs < recoverAfterMs) return null
        currentBps = (currentBps + stepUpBps).coerceAtMost(maxBps)
        lastChangeMs = nowMs
        return currentBps
    }
}
