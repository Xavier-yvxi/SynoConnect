package com.btproximity

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class MirrorPipelineTest {

    private val sc4 = byteArrayOf(0, 0, 0, 1)
    private val sc3 = byteArrayOf(0, 0, 1)

    private fun nal(type: Int, payloadLen: Int, startCode: ByteArray = sc4): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(startCode)
        out.write(0x60 or type) // nal_ref_idc=3
        for (i in 0 until payloadLen) out.write(0x80 + (i % 0x7F)) // 不含 00 00 0x 序列
        return out.toByteArray()
    }

    private class Unit(val bytes: ByteArray, val key: Boolean)

    private fun split(stream: ByteArray, chunk: Int): List<Unit> {
        val units = mutableListOf<Unit>()
        val s = AnnexBAccessUnitSplitter { d, o, l, k -> units.add(Unit(d.copyOfRange(o, o + l), k)) }
        var i = 0
        while (i < stream.size) {
            val n = minOf(chunk, stream.size - i)
            s.feed(stream, i, n)
            i += n
        }
        return units
    }

    @Test
    fun splitterMergesSpsPpsIntoIdrAndEmitsStreamThatStartsWithSps() {
        val sps = nal(7, 10)
        val pps = nal(8, 4)
        val idr = nal(5, 300)
        val p1 = nal(1, 50)
        val p2 = nal(1, 60)
        val trailing = nal(1, 5)
        val stream = sps + pps + idr + p1 + p2 + trailing

        for (chunk in intArrayOf(1, 3, 7, 64, 100_000)) {
            val units = split(stream, chunk)
            // 旧实现：流以 SPS 开头时一个单元都不会输出
            assertEquals("chunk=$chunk", 3, units.size)
            assertArrayEquals(sps + pps + idr, units[0].bytes)
            assertTrue(units[0].key)
            assertArrayEquals(p1, units[1].bytes)
            assertFalse(units[1].key)
            assertArrayEquals(p2, units[2].bytes)
        }
    }

    @Test
    fun splitterHandlesThreeByteStartCodesAndLeadingGarbage() {
        val garbage = byteArrayOf(0x12, 0x34, 0x56)
        val idr = nal(5, 40, sc3)
        val p = nal(1, 20, sc3)
        val end = nal(1, 3, sc3)
        val units = split(garbage + idr + p + end, 5)
        assertEquals(2, units.size)
        assertArrayEquals(idr, units[0].bytes)
        assertTrue(units[0].key)
        assertArrayEquals(p, units[1].bytes)
    }

    private fun frame(kind: Byte, now: Long, len: Int = 1000) =
        MirrorFrameQueue.Frame(kind, 1080, 2400, ByteArray(len), len, now)

    @Test
    fun queueDropsToNextKeyFrameWhenCongested() {
        val q = MirrorFrameQueue(maxQueuedFrames = 3, maxQueuedBytes = 1 shl 30, maxFrameAgeMs = 10_000L)
        assertFalse(q.offer(frame(MirrorKinds.H264_KEY, 0), 0).requestKeyFrame)
        assertFalse(q.offer(frame(MirrorKinds.H264_DELTA, 1), 1).requestKeyFrame)
        assertFalse(q.offer(frame(MirrorKinds.H264_DELTA, 2), 2).requestKeyFrame)
        // 第 4 帧到来时队列已有 3 帧 → 拥塞：清空视频帧、请求关键帧
        val r = q.offer(frame(MirrorKinds.H264_DELTA, 3), 3)
        assertTrue(r.requestKeyFrame)
        assertTrue(r.congested)
        assertTrue(q.waitingForKey)
        assertEquals(0, q.size)
        // 等待关键帧期间的非关键帧全部丢弃（不能发送：解码器缺少参考帧会花屏）
        assertFalse(q.offer(frame(MirrorKinds.H264_DELTA, 4), 4).requestKeyFrame)
        assertEquals(0, q.size)
        // 超过 1s 仍未收到关键帧 → 重新请求
        assertTrue(q.offer(frame(MirrorKinds.H264_DELTA, 1_100), 1_100).requestKeyFrame)
        // 关键帧到达后恢复正常
        q.offer(frame(MirrorKinds.H264_KEY, 1_200), 1_200)
        assertFalse(q.waitingForKey)
        q.offer(frame(MirrorKinds.H264_DELTA, 1_201), 1_201)
        assertEquals(2, q.size)
        assertEquals(MirrorKinds.H264_KEY, q.take()!!.kind)
        assertEquals(MirrorKinds.H264_DELTA, q.take()!!.kind)
        assertTrue(q.droppedFrames >= 4)
    }

    @Test
    fun queueDetectsCongestionByFrameAge() {
        val q = MirrorFrameQueue(maxQueuedFrames = 100, maxQueuedBytes = 1 shl 30, maxFrameAgeMs = 250L)
        q.offer(frame(MirrorKinds.H264_KEY, 0), 0)
        assertFalse(q.offer(frame(MirrorKinds.H264_DELTA, 200), 200).congested)
        assertTrue(q.offer(frame(MirrorKinds.H264_DELTA, 300), 300).congested)
    }

    @Test
    fun queueFlushesCongestedLegacyH264AndKeepsOnlyLatestJpeg() {
        val q = MirrorFrameQueue(maxQueuedFrames = 2, maxQueuedBytes = 1 shl 30, maxFrameAgeMs = 1L)
        var sawKeyframeReq = false
        repeat(5) {
            val res = q.offer(frame(MirrorKinds.H264, it.toLong() * 100), it.toLong() * 100)
            if (res.requestKeyFrame) sawKeyframeReq = true
        }
        assertTrue(sawKeyframeReq)
        assertTrue(q.size <= 2)

        val j = MirrorFrameQueue()
        j.offer(frame(MirrorKinds.JPEG, 0, 10), 0)
        j.offer(frame(MirrorKinds.STATUS, 1, 3), 1)
        assertTrue(j.offer(frame(MirrorKinds.JPEG, 2, 20), 2).congested)
        assertEquals(2, j.size)
        assertEquals(MirrorKinds.STATUS, j.take()!!.kind)
        assertEquals(20, j.take()!!.length)
    }

    @Test
    fun queueCloseUnblocksTake() {
        val q = MirrorFrameQueue()
        val t = Thread { q.close() }
        t.start()
        assertNull(q.take())
        t.join()
    }

    @Test
    fun bitrateBacksOffOnCongestionAndRecovers() {
        val b = MirrorBitrateController(maxBps = 10_000_000, minBps = 2_000_000, recoverAfterMs = 8_000L, stepUpBps = 1_000_000)
        assertEquals(7_000_000, b.onCongestion(0))
        assertNull("同一突发内只降一次", b.onCongestion(100))
        assertEquals(4_900_000, b.onCongestion(1_000))
        assertNull(b.onTick(5_000))
        assertEquals(5_900_000, b.onTick(9_100))
        assertNull(b.onTick(9_200))
        var now = 9_100L
        var last: Int? = 0
        while (b.currentBps < b.maxBps) {
            now += 8_001L
            last = b.onTick(now)
            assertNotNull(last)
        }
        assertEquals(10_000_000, b.currentBps)
        repeat(20) { b.onCongestion(100_000L + it * 1_000L) }
        assertEquals(2_000_000, b.currentBps)
    }
}
