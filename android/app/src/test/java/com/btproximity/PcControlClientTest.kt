package com.btproximity

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.EOFException
import java.net.InetAddress
import java.net.ServerSocket
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class PcControlClientTest {
    @Test fun bleRequiresVerifiedPeerCurrentApprovalAndSignedReceipt() {
        val key = ByteArray(32) { it.toByte() }
        val id = ByteArray(16)
        val nonce = ByteArray(25).also { it[0] = BtpProtocol.VERSION }
        val cmd = RemoteCommand.UNLOCK_ONCE
        var approved = false
        val session = BleCommandSession(cmd, PcControlClient.hmacAuth(id) { hmac(key, it) }) { approved }
        fun send(kind: Int, bytes: ByteArray): Boolean {
            for (i in bytes.indices step 17) {
                val end = minOf(i + 17, bytes.size)
                val tag = kind + if (end == bytes.size) 128 else 0
                if (!session.write("pc", byteArrayOf(tag.toByte(), (i shr 8).toByte(), i.toByte()) +
                        bytes.copyOfRange(i, end))) return false
            }
            return true
        }
        val hello = buildServerHello(key, id, nonce)
        assertFalse(send(1, hello))
        approved = true
        assertFalse(send(1, buildServerHello(ByteArray(32), id, nonce)))
        assertNull(session.read("pc", 0))
        assertTrue(send(1, hello))
        assertNull(session.read("other", 0))
        assertEquals(33, session.read("pc", 0)!!.size)
        approved = false
        assertNull(session.read("pc", 0))
        approved = true
        val json = """{"ok":true,"locked":false,"state":"Present","source":"ble","keepAliveSeconds":0}""".toByteArray()
        assertFalse(send(2, buildSignedResponseFrame(ByteArray(32), id, nonce, cmd.code, json)))
        assertTrue(send(2, buildSignedResponseFrame(key, id, nonce, cmd.code, json)))
        assertTrue(session.result.get().ok)
        assertNull(session.read("pc", 0))
    }
    private fun hmac(key: ByteArray, msg: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(msg)
        }

    private fun buildServerHello(key: ByteArray, pcId: ByteArray, challenge: ByteArray): ByteArray {
        val srvMac = hmac(key, PcControlClient.buildServerChallengeMacInput(pcId, challenge))
        return challenge + srvMac
    }

    private fun buildSignedResponseFrame(
        key: ByteArray,
        pcId: ByteArray,
        challenge: ByteArray,
        cmd: Byte,
        jsonBytes: ByteArray,
    ): ByteArray {
        val respMac = hmac(key, PcControlClient.buildServerResponseMacInput(pcId, challenge, cmd, jsonBytes))
        val frame = ByteArray(4 + jsonBytes.size + PcControlClient.MAC_LEN)
        val len = jsonBytes.size
        frame[0] = ((len ushr 24) and 0xFF).toByte()
        frame[1] = ((len ushr 16) and 0xFF).toByte()
        frame[2] = ((len ushr 8) and 0xFF).toByte()
        frame[3] = (len and 0xFF).toByte()
        jsonBytes.copyInto(frame, 4)
        respMac.copyInto(frame, 4 + jsonBytes.size)
        return frame
    }

    @Test
    fun wireFormat_mutualHmacInputsAndRequest_matchesSpec() {
        val key = ByteArray(32) { it.toByte() }
        val pcId = ByteArray(16) { (50 + it).toByte() }
        val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { i ->
            if (i == 0) BtpProtocol.VERSION else (i * 7).toByte()
        }

        // Step 1: "BTP1-SRV"(8) | pcId(16) | challenge(25) = 49B
        val srvInput = PcControlClient.buildServerChallengeMacInput(pcId, challenge)
        assertEquals(49, srvInput.size)
        assertArrayEquals("BTP1-SRV".toByteArray(Charsets.US_ASCII) + pcId + challenge, srvInput)

        // Step 2: "BTP1-CMD"(8) | cmd(1) | pcId(16) | challenge(25) = 50B
        val macInput = PcControlClient.buildCommandMacInput(RemoteCommand.LOCK_NOW.code, pcId, challenge)
        assertEquals(50, macInput.size)
        val expectedInput = "BTP1-CMD".toByteArray(Charsets.US_ASCII) +
            byteArrayOf(RemoteCommand.LOCK_NOW.code) +
            pcId +
            challenge
        assertArrayEquals(expectedInput, macInput)

        val mac = hmac(key, macInput)
        val req = PcControlClient.buildCommandRequest(RemoteCommand.LOCK_NOW.code, mac)
        assertEquals(33, req.size)
        assertEquals(RemoteCommand.LOCK_NOW.code, req[0])
        assertArrayEquals(mac, req.copyOfRange(1, 33))

        // Step 3: "BTP1-SRVR"(9) | pcId(16) | challenge(25) | cmd(1) | jsonLen(4 BE) | jsonBytes
        val json = """{"ok":true}""".toByteArray(Charsets.UTF_8)
        val respInput = PcControlClient.buildServerResponseMacInput(pcId, challenge, RemoteCommand.LOCK_NOW.code, json)
        assertEquals(9 + 16 + 25 + 1 + 4 + json.size, respInput.size)
        val expectedRespInput = "BTP1-SRVR".toByteArray(Charsets.US_ASCII) +
            pcId +
            challenge +
            byteArrayOf(RemoteCommand.LOCK_NOW.code, 0, 0, 0, json.size.toByte()) +
            json
        assertArrayEquals(expectedRespInput, respInput)
    }

    @Test
    fun execute_allCommands_completeMutualHmacHandshakeAndParseSnapshot() {
        val key = ByteArray(32) { (it + 11).toByte() }
        val pcId = ByteArray(16) { (it + 22).toByte() }

        for (cmd in RemoteCommand.entries) {
            val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { i ->
                if (i == 0) BtpProtocol.VERSION else (i + cmd.code.toInt()).toByte()
            }
            val expectedJson =
                """{"state":"Present","locked":${cmd == RemoteCommand.LOCK_NOW},"source":"hybrid","rssi":-62,"keepAliveSeconds":${if (cmd == RemoteCommand.KEEP_ALIVE_15M) 900 else 0},"ok":true,"message":"已执行:${cmd.wireName}"}"""
            val jsonBytes = expectedJson.toByteArray(Charsets.UTF_8)

            ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { ss ->
                val serverThread = Thread {
                    ss.accept().use { s ->
                        s.soTimeout = 2000
                        val out = s.getOutputStream()
                        val input = s.getInputStream()
                        // Step 1: send 57B challenge | serverMac
                        out.write(buildServerHello(key, pcId, challenge))
                        out.flush()
                        // Step 2: read 33B command request and verify cmdMac
                        val req = ByteArray(PcControlClient.REQUEST_LEN)
                        var off = 0
                        while (off < req.size) {
                            val n = input.read(req, off, req.size - off)
                            if (n <= 0) throw EOFException("unexpected EOF")
                            off += n
                        }
                        val rxCmd = req[0]
                        val rxMac = req.copyOfRange(1, 33)
                        val expMac = hmac(key, PcControlClient.buildCommandMacInput(rxCmd, pcId, challenge))
                        if (rxCmd != cmd.code || !MessageDigest.isEqual(expMac, rxMac)) {
                            return@use
                        }
                        // Step 3: reply 4B BE length | UTF-8 JSON | 32B respMac
                        out.write(buildSignedResponseFrame(key, pcId, challenge, cmd.code, jsonBytes))
                        out.flush()
                    }
                }.apply { isDaemon = true; start() }

                val snap = PcControlClient.execute(
                    host = "127.0.0.1",
                    port = ss.localPort,
                    command = cmd,
                    auth = PcControlClient.hmacAuth(pcId) { msg -> hmac(key, msg) },
                    timeoutMs = 2000,
                )
                serverThread.join(2000)

                assertTrue("Command $cmd should succeed: ${snap.message}", snap.ok)
                assertEquals("Present", snap.state)
                assertEquals(cmd == RemoteCommand.LOCK_NOW, snap.locked)
                assertEquals("hybrid", snap.source)
                assertEquals(-62, snap.rssi)
                assertEquals(if (cmd == RemoteCommand.KEEP_ALIVE_15M) 900 else 0, snap.keepAliveSeconds)
                assertEquals("已执行:${cmd.wireName}", snap.message)
            }
        }
    }

    @Test
    fun execute_tamperedServerMac_abortsBeforeSigningCommand() {
        val key = ByteArray(32) { (it + 19).toByte() }
        val pcId = ByteArray(16) { (it + 29).toByte() }
        val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { if (it == 0) 1 else (it + 4).toByte() }
        val signCalls = AtomicInteger(0)

        ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { ss ->
            val t = Thread {
                ss.accept().use { s ->
                    s.soTimeout = 2000
                    val hello = buildServerHello(key, pcId, challenge)
                    hello[hello.lastIndex] = (hello[hello.lastIndex].toInt() xor 0xFF).toByte() // 篡改 serverMac
                    s.getOutputStream().write(hello)
                    s.getOutputStream().flush()
                }
            }.apply { isDaemon = true; start() }

            val baseAuth = PcControlClient.hmacAuth(pcId) { msg -> hmac(key, msg) }
            val countingAuth = object : PcControlClient.HandshakeAuth {
                override fun verifyServerChallenge(ch: ByteArray, sm: ByteArray): Boolean =
                    baseAuth.verifyServerChallenge(ch, sm)
                override fun signCommand(cmd: Byte, ch: ByteArray): ByteArray? {
                    signCalls.incrementAndGet()
                    return baseAuth.signCommand(cmd, ch)
                }
                override fun verifyServerResponse(ch: ByteArray, cmd: Byte, jb: ByteArray, rm: ByteArray): Boolean =
                    baseAuth.verifyServerResponse(ch, cmd, jb, rm)
            }

            val snap = PcControlClient.execute(
                host = "127.0.0.1",
                port = ss.localPort,
                command = RemoteCommand.LOCK_NOW,
                auth = countingAuth,
                timeoutMs = 2000,
            )
            t.join(2000)

            assertFalse("Tampered serverMac must be rejected", snap.ok)
            assertEquals("Client must NOT sign command when serverMac is invalid", 0, signCalls.get())
        }
    }

    @Test
    fun execute_tamperedRespMacOrJson_rejectsUntrustedStatus() {
        val key = ByteArray(32) { (it + 41).toByte() }
        val pcId = ByteArray(16) { (it + 43).toByte() }
        val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { if (it == 0) 1 else (it * 3).toByte() }
        val jsonBytes = """{"state":"Present","locked":true,"source":"p2p","rssi":-50,"keepAliveSeconds":0,"ok":true,"message":"fake locked"}"""
            .toByteArray(Charsets.UTF_8)

        // Case 1: 篡改 respMac 尾部字节
        ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { ss ->
            val t = Thread {
                ss.accept().use { s ->
                    s.soTimeout = 2000
                    s.getOutputStream().write(buildServerHello(key, pcId, challenge))
                    s.getOutputStream().flush()
                    val req = ByteArray(PcControlClient.REQUEST_LEN)
                    s.getInputStream().read(req)
                    val frame = buildSignedResponseFrame(key, pcId, challenge, RemoteCommand.LOCK_NOW.code, jsonBytes)
                    frame[frame.lastIndex] = (frame[frame.lastIndex].toInt() xor 0x01).toByte()
                    s.getOutputStream().write(frame)
                    s.getOutputStream().flush()
                }
            }.apply { isDaemon = true; start() }

            val snap = PcControlClient.execute(
                host = "127.0.0.1",
                port = ss.localPort,
                command = RemoteCommand.LOCK_NOW,
                auth = PcControlClient.hmacAuth(pcId) { msg -> hmac(key, msg) },
                timeoutMs = 2000,
            )
            t.join(2000)
            assertFalse("Tampered respMac must fail", snap.ok)
            assertFalse("Tampered response must not report locked=true", snap.locked)
        }

        // Case 2: 篡改 JSON 正文而保留旧 respMac
        ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { ss ->
            val t = Thread {
                ss.accept().use { s ->
                    s.soTimeout = 2000
                    s.getOutputStream().write(buildServerHello(key, pcId, challenge))
                    s.getOutputStream().flush()
                    val req = ByteArray(PcControlClient.REQUEST_LEN)
                    s.getInputStream().read(req)
                    val frame = buildSignedResponseFrame(key, pcId, challenge, RemoteCommand.LOCK_NOW.code, jsonBytes)
                    // 将 JSON 中的 "fake" 改为 "FAke"
                    val idx = jsonBytes.indexOf('f'.code.toByte())
                    frame[4 + idx] = 'F'.code.toByte()
                    s.getOutputStream().write(frame)
                    s.getOutputStream().flush()
                }
            }.apply { isDaemon = true; start() }

            val snap = PcControlClient.execute(
                host = "127.0.0.1",
                port = ss.localPort,
                command = RemoteCommand.LOCK_NOW,
                auth = PcControlClient.hmacAuth(pcId) { msg -> hmac(key, msg) },
                timeoutMs = 2000,
            )
            t.join(2000)
            assertFalse("Tampered JSON body must fail respMac verification", snap.ok)
        }
    }

    @Test
    fun execute_oversizedResponseLengthOrBadAuth_failsCleanly() {
        val key = ByteArray(32) { (it + 3).toByte() }
        val pcId = ByteArray(16) { (it + 5).toByte() }
        val challenge = ByteArray(BtpProtocol.CHALLENGE_LEN) { if (it == 0) 1 else it.toByte() }

        // 1. 响应长度 > 4096 被客户端拒绝
        ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { ss ->
            val t = Thread {
                ss.accept().use { s ->
                    s.soTimeout = 2000
                    s.getOutputStream().write(buildServerHello(key, pcId, challenge))
                    s.getOutputStream().flush()
                    val req = ByteArray(PcControlClient.REQUEST_LEN)
                    s.getInputStream().read(req)
                    // 4097 = 0x00001001
                    s.getOutputStream().write(byteArrayOf(0, 0, 0x10, 0x01))
                    s.getOutputStream().flush()
                }
            }.apply { isDaemon = true; start() }

            val snap = PcControlClient.execute(
                host = "127.0.0.1",
                port = ss.localPort,
                command = RemoteCommand.STATUS,
                auth = PcControlClient.hmacAuth(pcId) { msg -> hmac(key, msg) },
                timeoutMs = 2000,
            )
            t.join(2000)
            assertFalse(snap.ok)
            assertTrue(snap.message!!.contains("4097"))
        }

        // 2. 服务端验签失败直接断开连接
        ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { ss ->
            val t = Thread {
                ss.accept().use { s ->
                    s.soTimeout = 2000
                    s.getOutputStream().write(buildServerHello(key, pcId, challenge))
                    s.getOutputStream().flush()
                    val req = ByteArray(PcControlClient.REQUEST_LEN)
                    s.getInputStream().read(req)
                    // 直接断开不回复
                }
            }.apply { isDaemon = true; start() }

            val snap = PcControlClient.execute(
                host = "127.0.0.1",
                port = ss.localPort,
                command = RemoteCommand.LOCK_NOW,
                auth = PcControlClient.hmacAuth(pcId) { msg -> hmac(key, msg) },
                timeoutMs = 2000,
            )
            t.join(2000)
            assertFalse(snap.ok)
        }
    }

    @Test
    fun parseSnapshot_supportsBothCamelCaseAndPascalCaseAndNulls() {
        val pascal = """{"State":"Away","Locked":true,"Source":"ble","Rssi":null,"KeepAliveSeconds":0,"Ok":true,"Message":"locked \"now\""}"""
        val s = PcControlClient.parseSnapshot(pascal)!!
        assertEquals("Away", s.state)
        assertTrue(s.locked)
        assertEquals("ble", s.source)
        assertNull(s.rssi)
        assertEquals(0, s.keepAliveSeconds)
        assertTrue(s.ok)
        assertEquals("locked \"now\"", s.message)
    }
}
