package com.btproximity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.EOFException
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class P2pChallengeServerTest {
    private fun hmac(key: ByteArray, msg: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(msg)
        }

    private fun readFull(sock: Socket, len: Int): ByteArray {
        val resp = ByteArray(len)
        var read = 0
        while (read < len) {
            val n = sock.getInputStream().read(resp, read, len - read)
            if (n <= 0) throw EOFException("unexpected EOF")
            read += n
        }
        return resp
    }

    @Test
    fun tcpChallenge_validUnlocked_returns34ByteResponse() {
        val key = ByteArray(32) { (it + 1).toByte() }
        val pcId = ByteArray(16) { (it + 10).toByte() }
        val server = P2pChallengeServer(
            port = 0,
            responder = { ch -> BtpProtocol.respond({ msg -> hmac(key, msg) }, pcId, ch, true) }
        )
        assertTrue(server.start())
        try {
            val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { if (it == 0) 1 else it.toByte() }
            Socket("127.0.0.1", server.boundPort).use { s ->
                s.soTimeout = 2000
                s.getOutputStream().write(challenge)
                s.getOutputStream().flush()
                val resp = readFull(s, P2pChallengeServer.RESPONSE_LEN)
                assertEquals(BtpProtocol.VERSION, resp[0])
                assertEquals(BtpProtocol.FLAG_UNLOCKED, resp[1])
                val expected = BtpProtocol.respond({ msg -> hmac(key, msg) }, pcId, challenge, true)!!
                assertTrue(expected.contentEquals(resp))
            }
            // 未认证 TCP 挑战绝不能修改 lastPeerIp，防止局域网主机投毒劫持远程控制目标
            assertNull(server.lastPeerIp)
        } finally {
            server.stop()
        }
    }

    @Test
    fun tcpChallenge_lockedRejected_closesWithoutResponse() {
        val server = P2pChallengeServer(port = 0, responder = { null })
        assertTrue(server.start())
        try {
            val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { if (it == 0) 1 else 2 }
            Socket("127.0.0.1", server.boundPort).use { s ->
                s.soTimeout = 2000
                s.getOutputStream().write(challenge)
                s.getOutputStream().flush()
                val first = s.getInputStream().read()
                assertEquals(-1, first)
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun tcpChallenge_trickleWrite_enforcesOverallDeadline() {
        val server = P2pChallengeServer(
            port = 0,
            responder = { ByteArray(P2pChallengeServer.RESPONSE_LEN) { 1 } },
            clientTimeoutMs = 300,
        )
        assertTrue(server.start())
        try {
            val startNanos = System.nanoTime()
            var disconnected = false
            Socket("127.0.0.1", server.boundPort).use { s ->
                s.soTimeout = 1000
                val out = s.getOutputStream()
                try {
                    for (i in 0 until BtpProtocol.CHALLENGE_LEN) {
                        out.write(if (i == 0) 1 else i)
                        out.flush()
                        Thread.sleep(60)
                    }
                    // 若未在写阶段触发断开，尝试读应答也应直接 EOF（被服务端整体超时关闭）
                    if (s.getInputStream().read() == -1) {
                        disconnected = true
                    }
                } catch (_: IOException) {
                    disconnected = true
                }
            }
            val elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
            assertTrue("Trickle-write client must be closed on overall deadline", disconnected)
            assertTrue("Expected disconnect well before full 25*60ms trickle (elapsed=${elapsedMs}ms)", elapsedMs < 2000)
        } finally {
            server.stop()
        }
    }

    @Test
    fun tcpChallenge_exceedsConnectionCap_rejectsExcessImmediately() {
        val entered = CountDownLatch(2)
        val release = CountDownLatch(1)
        val server = P2pChallengeServer(
            port = 0,
            responder = {
                entered.countDown()
                release.await(3, TimeUnit.SECONDS)
                ByteArray(P2pChallengeServer.RESPONSE_LEN) { 0x2A }
            },
            maxConcurrentConnections = 2,
            clientTimeoutMs = 2500,
        )
        assertTrue(server.start())
        val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { if (it == 0) 1 else it.toByte() }
        val s1 = Socket("127.0.0.1", server.boundPort)
        val s2 = Socket("127.0.0.1", server.boundPort)
        try {
            s1.soTimeout = 3000
            s2.soTimeout = 3000
            s1.getOutputStream().write(challenge)
            s1.getOutputStream().flush()
            s2.getOutputStream().write(challenge)
            s2.getOutputStream().flush()
            assertTrue("First two clients should enter responder", entered.await(2, TimeUnit.SECONDS))

            // 第 3 个并发连接超过 Semaphore(2) 上限，应被立即拒绝断开而非排入无界队列
            var excessRejected = false
            Socket("127.0.0.1", server.boundPort).use { s3 ->
                s3.soTimeout = 1000
                try {
                    s3.getOutputStream().write(challenge)
                    s3.getOutputStream().flush()
                    val b = s3.getInputStream().read()
                    if (b == -1) excessRejected = true
                } catch (_: IOException) {
                    excessRejected = true
                }
            }
            assertTrue("3rd concurrent connection should be rejected", excessRejected)

            release.countDown()
            assertEquals(P2pChallengeServer.RESPONSE_LEN, readFull(s1, P2pChallengeServer.RESPONSE_LEN).size)
            assertEquals(P2pChallengeServer.RESPONSE_LEN, readFull(s2, P2pChallengeServer.RESPONSE_LEN).size)
        } finally {
            release.countDown()
            try { s1.close() } catch (_: Exception) {}
            try { s2.close() } catch (_: Exception) {}
            server.stop()
        }
    }

    @Test
    fun tcpChallenge_stopIsNonBlockingAndReusable() {
        val server = P2pChallengeServer(
            port = 0,
            responder = { ByteArray(P2pChallengeServer.RESPONSE_LEN) { 0x11 } },
            clientTimeoutMs = 3000,
        )
        assertTrue(server.start())
        val idle = Socket("127.0.0.1", server.boundPort)
        try {
            idle.soTimeout = 1500
            // 写入 1 字节确保已被 worker 接收并阻塞在 readExactly
            idle.getOutputStream().write(1)
            idle.getOutputStream().flush()
            Thread.sleep(50)

            val t0 = System.nanoTime()
            server.stop()
            val stopMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0)
            assertTrue("stop() should be non-blocking, took ${stopMs}ms", stopMs < 400)
            assertEquals(-1, server.boundPort)

            // 活动客户端连接应被立即打断
            val closed = try {
                idle.getInputStream().read() == -1
            } catch (_: IOException) {
                true
            }
            assertTrue("Active client socket should be closed by stop()", closed)
        } finally {
            try { idle.close() } catch (_: Exception) {}
        }

        // stop() 后应可安全重新 start() 并正常应答
        assertTrue(server.start())
        try {
            val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { if (it == 0) 1 else 7 }
            Socket("127.0.0.1", server.boundPort).use { s ->
                s.soTimeout = 2000
                s.getOutputStream().write(challenge)
                s.getOutputStream().flush()
                val resp = readFull(s, P2pChallengeServer.RESPONSE_LEN)
                assertEquals(0x11.toByte(), resp[0])
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun tcpChallenge_invalidPort_bindFailureReturnsFalse() {
        val lastErr = AtomicReference<String?>()
        val server = P2pChallengeServer(
            port = 70000, // 非法端口，必然触发 bind/InetSocketAddress 异常
            responder = { null },
            onStatus = { _, err -> lastErr.set(err) },
        )
        assertFalse(server.start())
        assertEquals(-1, server.boundPort)
        assertTrue(lastErr.get() != null)
        server.stop()
    }

    @Test
    fun tcpChallenge_v2Ecdsa_returnsVariableLengthDerSignature() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()
        val pcId = ByteArray(16) { (it + 21).toByte() }
        val label = "BTP2-RESP".toByteArray(Charsets.US_ASCII)

        val server = P2pChallengeServer(
            port = 0,
            responder = { ch ->
                if (ch.size != BtpProtocol.CHALLENGE_LEN || ch[0] != EcdsaKeyVault.VERSION) {
                    null
                } else {
                    val flags = EcdsaKeyVault.FLAG_UNLOCKED
                    val payload = label + pcId + ch + byteArrayOf(flags)
                    val derSig = Signature.getInstance("SHA256withECDSA").run {
                        initSign(kp.private)
                        update(payload)
                        sign()
                    }
                    byteArrayOf(EcdsaKeyVault.VERSION, flags, derSig.size.toByte()) + derSig
                }
            }
        )
        assertTrue(server.start())
        try {
            val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { if (it == 0) EcdsaKeyVault.VERSION else (it * 5).toByte() }
            Socket("127.0.0.1", server.boundPort).use { s ->
                s.soTimeout = 2000
                s.getOutputStream().write(challenge)
                s.getOutputStream().flush()

                val header = readFull(s, 3)
                assertEquals(EcdsaKeyVault.VERSION, header[0])
                assertEquals(EcdsaKeyVault.FLAG_UNLOCKED, header[1])
                val sigLen = header[2].toInt() and 0xFF
                assertTrue("Expected P-256 DER sig length in 64..74, got $sigLen", sigLen in 64..74)

                val derSig = readFull(s, sigLen)
                assertEquals("Expected clean EOF after variable-length v2 response", -1, s.getInputStream().read())

                val payload = label + pcId + challenge + byteArrayOf(header[1])
                val verified = Signature.getInstance("SHA256withECDSA").run {
                    initVerify(kp.public)
                    update(payload)
                    verify(derSig)
                }
                assertTrue("ECDSA DER signature over TCP must verify", verified)
            }
        } finally {
            server.stop()
        }
    }

    @Test
    fun tcpChallenge_outOfBoundsResponseLength_closesWithoutResponse() {
        for (badLen in listOf(2, 81)) {
            val server = P2pChallengeServer(port = 0, responder = { ByteArray(badLen) { 2 } })
            assertTrue(server.start())
            try {
                val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { if (it == 0) 2 else 3 }
                Socket("127.0.0.1", server.boundPort).use { s ->
                    s.soTimeout = 2000
                    s.getOutputStream().write(challenge)
                    s.getOutputStream().flush()
                    assertEquals("Response length $badLen must be rejected", -1, s.getInputStream().read())
                }
            } finally {
                server.stop()
            }
        }
    }

    @Test
    fun udpDiscovery_validMutualHmacRequest_returnsAuthenticated43ByteHereReply() {
        val key = ByteArray(32) { (it + 33).toByte() }
        val pcId = ByteArray(16) { (it + 55).toByte() }
        lateinit var server: P2pChallengeServer
        server = P2pChallengeServer(
            port = 0,
            responder = { null },
            discoveryResponder = { reqPcId, nonce, tsBytes, pcMac ->
                if (!MessageDigest.isEqual(reqPcId, pcId)) {
                    null
                } else {
                    val expectedPcMac = hmac(key, P2pChallengeServer.buildDiscoveryReqSignedInput(pcId, nonce, tsBytes))
                    if (!MessageDigest.isEqual(expectedPcMac, pcMac)) {
                        null
                    } else {
                        hmac(key, P2pChallengeServer.buildDiscoveryMacInput(pcId, nonce, server.boundPort))
                    }
                }
            }
        )
        assertTrue(server.start())
        try {
            assertTrue(server.boundPort > 0)
            assertEquals(server.boundPort, server.discoveryPort)

            val nonce = ByteArray(16) { (it * 7 + 1).toByte() }
            val tsMs = 1_765_718_400_123L
            val req = P2pChallengeServer.buildDiscoveryRequest(pcId, nonce, tsMs) { msg -> hmac(key, msg) }
            assertEquals(P2pChallengeServer.DISCOVERY_REQ_LEN, req.size)
            assertEquals(81, req.size)

            DatagramSocket().use { client ->
                client.soTimeout = 1500
                val dest = InetAddress.getByName("127.0.0.1")
                client.send(DatagramPacket(req, req.size, dest, server.discoveryPort))

                val recvBuf = ByteArray(128)
                val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
                client.receive(recvPkt)

                assertEquals(P2pChallengeServer.DISCOVERY_RESP_LEN, recvPkt.length)
                val reply = recvBuf.copyOfRange(0, recvPkt.length)
                assertTrue(
                    P2pChallengeServer.DISCOVERY_RESP_MAGIC.contentEquals(reply.copyOfRange(0, 9))
                )
                val advertisedPort = ((reply[9].toInt() and 0xFF) shl 8) or (reply[10].toInt() and 0xFF)
                assertEquals(server.boundPort, advertisedPort)

                val expectedMac = hmac(
                    key,
                    P2pChallengeServer.buildDiscoveryMacInput(pcId, nonce, advertisedPort)
                )
                assertTrue(
                    "Discovery MAC must match HMAC-SHA256(key, BTP1-HERE|pcId|nonce|port)",
                    expectedMac.contentEquals(reply.copyOfRange(11, 43))
                )
            }
            assertEquals("127.0.0.1", server.lastPeerIp)
        } finally {
            server.stop()
            assertEquals(-1, server.discoveryPort)
        }
    }

    @Test
    fun udpDiscovery_rejectsTamperedPcMacWrongPcIdMalformedAndReplay_andRateLimits() {
        val key = ByteArray(32) { (it + 77).toByte() }
        val pcId = ByteArray(16) { (it + 12).toByte() }
        val wrongPcId = ByteArray(16) { (it + 99).toByte() }
        lateinit var server: P2pChallengeServer
        server = P2pChallengeServer(
            port = 0,
            responder = { null },
            discoveryResponder = { reqPcId, nonce, tsBytes, pcMac ->
                if (!MessageDigest.isEqual(reqPcId, pcId)) {
                    null
                } else {
                    val expectedPcMac = hmac(key, P2pChallengeServer.buildDiscoveryReqSignedInput(pcId, nonce, tsBytes))
                    if (!MessageDigest.isEqual(expectedPcMac, pcMac)) {
                        null
                    } else {
                        hmac(key, P2pChallengeServer.buildDiscoveryMacInput(pcId, nonce, server.boundPort))
                    }
                }
            }
        )
        assertTrue(server.start())
        try {
            val dest = InetAddress.getByName("127.0.0.1")
            val nonce1 = ByteArray(16) { (it + 1).toByte() }
            val nonce2 = ByteArray(16) { (it + 2).toByte() }
            val nonce3 = ByteArray(16) { (it + 3).toByte() }
            val tsMs = System.currentTimeMillis()

            DatagramSocket().use { client ->
                fun expectNoReply(payload: ByteArray, label: String) {
                    client.soTimeout = 180
                    client.send(DatagramPacket(payload, payload.size, dest, server.discoveryPort))
                    val recvBuf = ByteArray(128)
                    val gotReply = try {
                        client.receive(DatagramPacket(recvBuf, recvBuf.size))
                        true
                    } catch (_: SocketTimeoutException) {
                        false
                    }
                    assertFalse("$label should be ignored", gotReply)
                }

                // 1. 错误 pcId 被忽略，且不得写入 lastPeerIp
                val wrongPcIdReq = P2pChallengeServer.buildDiscoveryRequest(wrongPcId, nonce1, tsMs) { m -> hmac(key, m) }
                expectNoReply(wrongPcIdReq, "wrong pcId")
                assertNull("Wrong pcId must not set lastPeerIp", server.lastPeerIp)

                // 2. 合法 pcId 但篡改 pcMac 必须被拒绝且不得写入 lastPeerIp
                val tamperedReq = P2pChallengeServer.buildDiscoveryRequest(pcId, nonce1, tsMs) { m -> hmac(key, m) }
                tamperedReq[tamperedReq.lastIndex] = (tamperedReq[tamperedReq.lastIndex].toInt() xor 0xFF).toByte()
                expectNoReply(tamperedReq, "tampered pcMac")
                assertNull("Tampered pcMac must not set lastPeerIp", server.lastPeerIp)

                // 3. 旧版 41B / 过短包 / 过长包（>81B）均被忽略，且不会缩小后续接收缓冲长度
                expectNoReply("BTP1-DISC".toByteArray(Charsets.US_ASCII) + pcId + nonce1, "legacy 41B packet")
                expectNoReply("BTP1-DISC".toByteArray(Charsets.US_ASCII), "short packet")
                val valid1 = P2pChallengeServer.buildDiscoveryRequest(pcId, nonce1, tsMs) { m -> hmac(key, m) }
                expectNoReply(valid1 + byteArrayOf(0x42), "oversized 82B packet")
                assertNull("Malformed packets must not set lastPeerIp", server.lastPeerIp)

                // 4. 随后发送合法 81B 双向认证请求应立即收到 43B 应答，并记录 lastPeerIp
                client.soTimeout = 1500
                client.send(DatagramPacket(valid1, valid1.size, dest, server.discoveryPort))
                val buf1 = ByteArray(128)
                val pkt1 = DatagramPacket(buf1, buf1.size)
                client.receive(pkt1)
                assertEquals(P2pChallengeServer.DISCOVERY_RESP_LEN, pkt1.length)
                assertEquals("127.0.0.1", server.lastPeerIp)

                // 5. 100ms 内的连续新 nonce 请求应被限频丢弃
                val valid2 = P2pChallengeServer.buildDiscoveryRequest(pcId, nonce2, tsMs + 1) { m -> hmac(key, m) }
                expectNoReply(valid2, "rate-limited burst")

                // 6. 超过 100ms 后重放相同的 valid1（相同 nonce1）仍必须被 16-entry nonce 重放缓存拒绝！
                Thread.sleep(130)
                expectNoReply(valid1, "replayed valid1 nonce")

                // 7. 新的合法 nonce3 超过限频窗口后正常应答
                client.soTimeout = 1500
                val valid3 = P2pChallengeServer.buildDiscoveryRequest(pcId, nonce3, tsMs + 2) { m -> hmac(key, m) }
                client.send(DatagramPacket(valid3, valid3.size, dest, server.discoveryPort))
                val buf3 = ByteArray(128)
                val pkt3 = DatagramPacket(buf3, buf3.size)
                client.receive(pkt3)
                assertEquals(P2pChallengeServer.DISCOVERY_RESP_LEN, pkt3.length)
            }
        } finally {
            server.stop()
        }
    }
}
