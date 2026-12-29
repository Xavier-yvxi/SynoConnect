package com.btproximity

import android.content.Intent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.MessageDigest
import java.util.Collections
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/** 覆盖本轮审计修复中可在 JVM 上验证的纯逻辑。 */
class AuditFixesTest {
    @Test fun separateChallengeTimesDoNotMaskAStalledLink() {
        val history = ChallengeHistory()
        history.record("已应答(锁定)", false, 10)
        history.record("已应答(已解锁)", true, 30)
        assertEquals("BLE · 10 · 已应答(锁定)\nP2P · 30 · 已应答(已解锁)", history.summary { it.toString() })
        history.record("未订阅", false, 50)
        assertEquals(30L, history.p2p?.at)
        assertEquals("未订阅", history.ble?.result)
    }
    @Test fun adaptiveJpegQualityIsBounded() {
        assertEquals(40, MirrorQuality.jpeg(0))
        assertEquals(60, MirrorQuality.jpeg(6_000_000))
        assertEquals(80, MirrorQuality.jpeg(20_000_000))
    }
    @Test fun directQrRequiresExactNetworkAndPasswordFormat() {
        val code = "SCW1:DIRECT-A3-Syno-01234567:" + "B".repeat(32)
        assertTrue(DirectWifi.accepts(code))
        assertFalse(DirectWifi.accepts(code.dropLast(1)))
        assertFalse(DirectWifi.accepts(code.replace("DIRECT-A3", "other")))
        assertFalse(DirectWifi.accepts("$code:extra"))
    }
    @Test fun streamingUpdateRequiresDigestAndChecksKnownSize() {
        val digest = MessageDigest.getInstance("SHA-256").digest("apk".toByteArray())
        val hash = InterconnectClient.toHexLower(digest)
        for (bad in listOf("", "  ", "null", hash.drop(1), "g".repeat(64), "0".repeat(64))) {
            assertFalse(InterconnectClient.verifyUpdateDigest(digest, bad, 3, 3))
        }
        assertFalse(InterconnectClient.verifyUpdateDigest(digest, hash, 3, 4))
        assertTrue(InterconnectClient.verifyUpdateDigest(digest, hash.uppercase(), 3, 0))
        assertTrue(InterconnectClient.verifyUpdateDigest(digest, hash, 3, 3))
    }

    @Test
    fun pairingKeyAliasIsStablePerPcAndDistinctAcrossPcs() {
        val a = ByteArray(16) { it.toByte() }
        val b = ByteArray(16) { (it + 1).toByte() }
        assertEquals("btp_pairing_key_000102030405060708090a0b0c0d0e0f", KeyVault.pairingKeyAlias(a))
        assertEquals(KeyVault.pairingKeyAlias(a), KeyVault.pairingKeyAlias(a.copyOf()))
        assertNotEquals(KeyVault.pairingKeyAlias(a), KeyVault.pairingKeyAlias(b))
        val neg = ByteArray(16) { 0xFF.toByte() }
        assertEquals("btp_pairing_key_" + "ff".repeat(16), KeyVault.pairingKeyAlias(neg))
    }

    @Test
    fun updatePayloadRequiresMatchingShaAndSize() {
        val apk = ByteArray(4096) { (it * 31).toByte() }
        val sha = MessageDigest.getInstance("SHA-256").digest(apk).joinToString("") { "%02x".format(it) }
        assertTrue(InterconnectClient.verifyUpdatePayload(apk, sha, apk.size.toLong()))
        assertTrue(InterconnectClient.verifyUpdatePayload(apk, sha.uppercase(), 0L))
        // 旧实现：sha256 为空时直接跳过校验
        assertFalse(InterconnectClient.verifyUpdatePayload(apk, "", apk.size.toLong()))
        assertFalse(InterconnectClient.verifyUpdatePayload(apk, "zz" + sha.substring(2), 0L))
        assertFalse(InterconnectClient.verifyUpdatePayload(apk, sha.substring(1), 0L))
        assertFalse(InterconnectClient.verifyUpdatePayload(apk, sha, apk.size + 1L))
        val tampered = apk.copyOf().also { it[100] = (it[100] + 1).toByte() }
        assertFalse(InterconnectClient.verifyUpdatePayload(tampered, sha, apk.size.toLong()))
    }

    @Test
    fun pairingSecretTextIsDetected() {
        assertTrue(BtpProtocol.isPairingSecretText("btp1:AAAA"))
        assertTrue(BtpProtocol.isPairingSecretText("配对码 BTP1:abc"))
        assertFalse(BtpProtocol.isPairingSecretText("hello"))
        assertFalse(BtpProtocol.isPairingSecretText(null))
    }

    @Test
    fun dropOldestPolicyReleasesKeysOfDroppedTasks() {
        val inFlight = Collections.synchronizedSet(HashSet<String>())
        val gate = CountDownLatch(1)
        val started = CountDownLatch(1)
        val exec = ThreadPoolExecutor(
            1, 1, 0L, TimeUnit.MILLISECONDS, ArrayBlockingQueue(2),
            { r -> Thread(r).apply { isDaemon = true } },
            DropOldestReleasingPolicy { dropped -> (dropped as? KeyedTask)?.let { inFlight.remove(it.key) } },
        )
        fun submit(key: String, block: () -> Unit = {}) {
            inFlight.add(key)
            exec.execute(KeyedTask(key) {
                try { block() } finally { inFlight.remove(key) }
            })
        }
        submit("running") { started.countDown(); gate.await() }
        started.await()
        submit("q1")
        submit("q2")
        submit("q3") // 队列满：丢弃最旧的 q1，其 inFlight 键必须被释放
        assertFalse("被丢弃任务的去重键必须释放", inFlight.contains("q1"))
        assertTrue(inFlight.contains("q2"))
        assertTrue(inFlight.contains("q3"))
        gate.countDown()
        exec.shutdown()
        assertTrue(exec.awaitTermination(5, TimeUnit.SECONDS))
        assertTrue(inFlight.isEmpty())

        // 线程池关闭后提交：不抛异常，且键被释放
        inFlight.add("late")
        exec.execute(KeyedTask("late") { inFlight.remove("late") })
        assertFalse(inFlight.contains("late"))
    }

    @Test
    fun clipboardPollBacksOffWhenScreenOff() {
        assertEquals(1_500L, ProximityService.clipboardPollIntervalMs(true))
        assertTrue(ProximityService.clipboardPollIntervalMs(false) >= 5_000L)
    }

    @Test
    fun advertiseRetryBackoffIsMonotonicAndBounded() {
        var prev = 0L
        for (i in 0..10) {
            val d = ProximityService.advertiseRetryDelayMs(i)
            assertTrue(d >= prev)
            assertTrue(d in 1_000L..60_000L)
            prev = d
        }
    }

    @Test
    fun bootReceiverHandlesBootAndPackageReplaced() {
        assertTrue(BootReceiver.isHandledAction(Intent.ACTION_BOOT_COMPLETED))
        assertTrue(BootReceiver.isHandledAction(Intent.ACTION_MY_PACKAGE_REPLACED))
        assertFalse(BootReceiver.isHandledAction(Intent.ACTION_PACKAGE_REPLACED))
        assertFalse(BootReceiver.isHandledAction(null))
    }

    @Test
    fun clipboardSessionEpochAcceptsSmallerNumericSeqOnNewPcSession() {
        val oldSessionSeq = (900_000L shl 24) or 42L
        val restartedLowerSessionSeq = (12_345L shl 24) or 1L
        val sameSessionOlderSeq = (900_000L shl 24) or 41L
        val sameSessionSameSeq = (900_000L shl 24) or 42L
        val sameSessionNewerSeq = (900_000L shl 24) or 43L

        // 不同会话代次（即使数值更小，例如电脑重启 + 时钟回拨）也绝不能被判为过期
        assertFalse(ClipboardSyncClient.isRemoteSeqStale(restartedLowerSessionSeq, oldSessionSeq))
        // 同一会话代次内严格按低 24 位递增比较
        assertTrue(ClipboardSyncClient.isRemoteSeqStale(sameSessionOlderSeq, oldSessionSeq))
        assertTrue(ClipboardSyncClient.isRemoteSeqStale(sameSessionSameSeq, oldSessionSeq))
        assertFalse(ClipboardSyncClient.isRemoteSeqStale(sameSessionNewerSeq, oldSessionSeq))
    }

    @Test
    fun androidUpdateManifestAndApkSpecificVersionCodeExtraction() {
        val manifest = InterconnectClient.parseAndroidUpdateManifest(
            """{"versionCode":55,"versionName":"3.36","apkFile":"SynoConnect-3.36.apk","sha256":"sha256:abcd"}"""
        )
        assertEquals(55, manifest?.versionCode)
        assertEquals("3.36", manifest?.versionName)
        assertEquals("abcd", manifest?.sha256)

        val notesWithHistoricalFirst = """
            Previously fixed in versionCode: 51 and versionCode = 53.
            ### Downloads
            - `SynoConnect-3.36.apk` — Android 客户端（正式签名、`**versionCode**: 55`）
        """.trimIndent()
        assertEquals(
            55,
            InterconnectClient.extractVersionCodeForApk(notesWithHistoricalFirst, "SynoConnect-3.36.apk", "3.36")
        )
    }
}
