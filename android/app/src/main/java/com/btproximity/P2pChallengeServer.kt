package com.btproximity

import java.io.Closeable
import java.io.EOFException
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.Semaphore
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Wi-Fi Direct / P2P 点对点 TCP 挑战应答服务端与可选的双向 HMAC 认证 UDP 自动发现应答器。
 * - TCP: 与 PC 端 BtProximity.Protocol.TcpChallengeClient 兼容，读取 25B 挑战，返回 34B (v1) 或 3..80B (v2 ECDSA DER) 应答。
 * - UDP (可选): 监听同端口，仅响应 81B "BTP1-DISC"(9) | pcId(16) | nonce(16) | ts(8 BE) | pcMac(32)，
 *   校验 pcId + pcMac + 16 条有界 nonce 重放缓存后，返回 43B "BTP1-HERE" | port(2 BE) | mac(32)。
 */
class P2pChallengeServer(
    private val port: Int = DEFAULT_PORT,
    private val responder: (ByteArray) -> ByteArray?,
    private val onStatus: ((Boolean, String?) -> Unit)? = null,
    private val maxConcurrentConnections: Int = MAX_CONCURRENT_CONNECTIONS,
    private val clientTimeoutMs: Int = CLIENT_TIMEOUT_MS,
    private val discoveryResponder: ((ByteArray, ByteArray, ByteArray, ByteArray) -> ByteArray?)? = null,
    private val onPeerAuthenticated: ((String) -> Unit)? = null,
    private val responderWithPeer: ((ByteArray, String?) -> ByteArray?)? = null,
    private val discoveryResponderWithPeer: ((ByteArray, ByteArray, ByteArray, ByteArray, String?) -> ByteArray?)? = null,
) {
    companion object {
        const val DEFAULT_PORT = 47821
        const val RESPONSE_LEN = 34
        const val MIN_RESPONSE_LEN = 3
        const val MAX_RESPONSE_LEN = 80
        const val MAX_CONCURRENT_CONNECTIONS = 4
        const val CLIENT_TIMEOUT_MS = 3000

        val DISCOVERY_REQ_MAGIC: ByteArray = "BTP1-DISC".toByteArray(Charsets.US_ASCII)
        val DISCOVERY_RESP_MAGIC: ByteArray = "BTP1-HERE".toByteArray(Charsets.US_ASCII)
        const val DISCOVERY_REQ_SIGNED_LEN = 9 + 16 + 16 + 8       // 49B
        const val DISCOVERY_REQ_LEN = DISCOVERY_REQ_SIGNED_LEN + 32 // 81B
        const val DISCOVERY_RESP_LEN = 9 + 2 + 32                   // 43B
        const val DISCOVERY_REPLAY_CACHE_SIZE = 16
        private const val DISCOVERY_BUF_LEN = 128
        private const val DISCOVERY_RECV_BUF_BYTES = 4096
        private val DISCOVERY_MIN_INTERVAL_NANOS = TimeUnit.MILLISECONDS.toNanos(100L)

        /** 构造 UDP 发现请求 pcMac 的 HMAC-SHA256 输入："BTP1-DISC"(9) | pcId(16) | nonce(16) | ts(8 BE) = 49B。 */
        fun buildDiscoveryReqSignedInput(pcId: ByteArray, nonce: ByteArray, tsBytes: ByteArray): ByteArray {
            require(pcId.size == 16 && nonce.size == 16 && tsBytes.size == 8) {
                "Invalid discovery request MAC input parameters"
            }
            val out = ByteArray(DISCOVERY_REQ_SIGNED_LEN)
            DISCOVERY_REQ_MAGIC.copyInto(out, 0)
            pcId.copyInto(out, 9)
            nonce.copyInto(out, 25)
            tsBytes.copyInto(out, 41)
            return out
        }

        /** 构造完整的 81B 双向认证 UDP 发现请求："BTP1-DISC" | pcId(16) | nonce(16) | ts(8 BE) | pcMac(32)。 */
        fun buildDiscoveryRequest(
            pcId: ByteArray,
            nonce: ByteArray,
            tsMs: Long,
            hmac: (ByteArray) -> ByteArray,
        ): ByteArray {
            val tsBytes = ByteArray(8)
            for (i in 0 until 8) {
                tsBytes[i] = ((tsMs ushr ((7 - i) * 8)) and 0xFFL).toByte()
            }
            val signed = buildDiscoveryReqSignedInput(pcId, nonce, tsBytes)
            val mac = hmac(signed)
            require(mac.size == 32) { "pcMac must be 32 bytes" }
            val out = ByteArray(DISCOVERY_REQ_LEN)
            signed.copyInto(out, 0)
            mac.copyInto(out, DISCOVERY_REQ_SIGNED_LEN)
            return out
        }

        /** 构造 UDP 发现应答的 HMAC-SHA256 输入："BTP1-HERE"(9) | pcId(16) | nonce(16) | port(2 BE) = 43B。 */
        fun buildDiscoveryMacInput(pcId: ByteArray, nonce: ByteArray, port: Int): ByteArray {
            require(pcId.size == 16 && nonce.size == 16 && port in 1..65535) {
                "Invalid discovery MAC input parameters"
            }
            val out = ByteArray(9 + 16 + 16 + 2)
            DISCOVERY_RESP_MAGIC.copyInto(out, 0)
            pcId.copyInto(out, 9)
            nonce.copyInto(out, 25)
            out[41] = ((port ushr 8) and 0xFF).toByte()
            out[42] = (port and 0xFF).toByte()
            return out
        }

        private fun hasMagic(buf: ByteArray, offset: Int, magic: ByteArray): Boolean {
            if (offset < 0 || offset + magic.size > buf.size) return false
            for (i in magic.indices) {
                if (buf[offset + i] != magic[i]) return false
            }
            return true
        }

        private fun readExactly(sock: Socket, input: InputStream, buf: ByteArray, deadlineNanos: Long, maxTimeoutMs: Int) {
            var offset = 0
            while (offset < buf.size) {
                val remainingNanos = deadlineNanos - System.nanoTime()
                if (remainingNanos <= 0L) {
                    throw SocketTimeoutException("请求整体超时")
                }
                val remainingMs = ((remainingNanos + 999_999L) / 1_000_000L)
                    .coerceIn(1L, maxTimeoutMs.toLong())
                    .toInt()
                sock.soTimeout = remainingMs
                val n = input.read(buf, offset, buf.size - offset)
                if (n <= 0) throw EOFException("连接提前断开")
                offset += n
            }
        }

        private fun closeQuietly(c: Closeable?) {
            if (c == null) return
            try {
                c.close()
            } catch (_: Exception) {
            }
        }

        private fun normalizeHost(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            var h = raw.trim()
            val scopeIdx = h.indexOf('%')
            if (scopeIdx >= 0) h = h.substring(0, scopeIdx)
            if (h.startsWith("::ffff:", ignoreCase = true)) {
                h = h.substring(7)
            }
            if (h.isEmpty() || h == "0.0.0.0" || h == "::") return null
            return h
        }
    }

    private class Session(
        val ss: ServerSocket,
        val exec: ExecutorService,
        val permits: Semaphore,
        val activeSockets: MutableSet<Socket>,
        val udp: DatagramSocket? = null,
        @Volatile var acceptThread: Thread? = null,
        @Volatile var discoveryThread: Thread? = null,
    )

    private val lifecycleLock = Any()
    private val running = AtomicBoolean(false)

    @Volatile
    private var session: Session? = null

    internal val accepting: Boolean
        get() = session?.let { running.get() && !it.ss.isClosed && it.acceptThread?.isAlive == true } == true

    /** 最近一次通过已校验 pcId 的 UDP 发现协议认证的对端 PC IP 地址（不接受未认证 TCP 连接写入）。 */
    @Volatile
    var lastPeerIp: String? = null
        private set

    private fun recordPeer(addr: SocketAddress?) {
        val ip = normalizeHost((addr as? InetSocketAddress)?.address?.hostAddress) ?: return
        lastPeerIp = ip
        try {
            onPeerAuthenticated?.invoke(ip)
        } catch (_: Exception) {
        }
    }

    val boundPort: Int
        get() = session?.ss?.localPort ?: -1

    val discoveryPort: Int
        get() = session?.udp?.localPort ?: -1

    fun start(): Boolean {
        require(maxConcurrentConnections >= 1) { "maxConcurrentConnections must be >= 1" }
        require(clientTimeoutMs >= 50) { "clientTimeoutMs must be >= 50" }

        var errorMsg: String? = null
        var startedSession: Session? = null

        synchronized(lifecycleLock) {
            if (running.get()) return true
            var ss: ServerSocket? = null
            var udp: DatagramSocket? = null
            var exec: ExecutorService? = null
            try {
                val discFn = discoveryResponder
                val ephemeralPair = port == 0 && discFn != null
                var retries = if (ephemeralPair) 15 else 0
                while (true) {
                    try {
                        // Ask UDP for an available ephemeral port first, then reserve TCP on it.
                        if (ephemeralPair) udp = DatagramSocket(0)
                        ss = ServerSocket()
                        ss.reuseAddress = true
                        ss.bind(InetSocketAddress(udp?.localPort ?: port), (maxConcurrentConnections * 2).coerceAtLeast(4))
                        if (discFn != null) {
                            try {
                                val socket = udp ?: DatagramSocket(null).also { udp = it }
                                if (!socket.isBound) {
                                    socket.reuseAddress = true
                                    socket.bind(InetSocketAddress(ss.localPort))
                                }
                                socket.receiveBufferSize = DISCOVERY_RECV_BUF_BYTES
                            } catch (e: Exception) {
                                closeQuietly(udp)
                                udp = null
                                if (ephemeralPair) throw e
                                errorMsg = "UDP 自动发现无法启动（端口 $port），TCP 仍可使用，请手动配置 IP 或检查端口占用"
                            }
                        }
                        break
                    } catch (e: java.net.BindException) {
                        closeQuietly(udp)
                        closeQuietly(ss)
                        udp = null
                        ss = null
                        if (retries-- <= 0) throw e
                    }
                }
                val discoverySocket = udp
                exec = ThreadPoolExecutor(
                    maxConcurrentConnections,
                    maxConcurrentConnections,
                    30L,
                    TimeUnit.SECONDS,
                    ArrayBlockingQueue(maxConcurrentConnections),
                    { r -> Thread(r, "btp-p2p-worker").apply { isDaemon = true } }
                ).apply {
                    allowCoreThreadTimeOut(true)
                }
                val s = Session(
                    ss = ss,
                    exec = exec,
                    permits = Semaphore(maxConcurrentConnections),
                    activeSockets = ConcurrentHashMap.newKeySet(),
                    udp = udp,
                )
                session = s
                running.set(true)
                s.acceptThread = Thread({ acceptLoop(s) }, "btp-p2p-accept").apply {
                    isDaemon = true
                    start()
                }
                if (discoverySocket != null && discFn != null) {
                    s.discoveryThread = Thread({ discoveryLoop(s, discoverySocket, discFn) }, "btp-p2p-discovery").apply {
                        isDaemon = true
                        start()
                    }
                }
                startedSession = s
            } catch (e: Exception) {
                running.set(false)
                session = null
                closeQuietly(udp)
                closeQuietly(ss)
                try {
                    exec?.shutdownNow()
                } catch (_: Exception) {
                }
                errorMsg = "${e.javaClass.simpleName}: ${e.message}"
            }
        }

        if (startedSession != null) {
            if (running.get() && session === startedSession) {
                onStatus?.invoke(true, errorMsg)
            }
            return true
        }
        onStatus?.invoke(false, errorMsg)
        return false
    }

    private fun acceptLoop(s: Session) {
        while (running.get() && session === s && !s.ss.isClosed) {
            val sock = try {
                s.ss.accept()
            } catch (_: Exception) {
                break
            }
            if (!running.get() || session !== s) {
                closeQuietly(sock)
                break
            }
            if (!s.permits.tryAcquire()) {
                closeQuietly(sock)
                continue
            }
            s.activeSockets.add(sock)
            if (!running.get() || session !== s) {
                s.activeSockets.remove(sock)
                s.permits.release()
                closeQuietly(sock)
                break
            }
            try {
                s.exec.execute { handleClient(s, sock) }
            } catch (_: RejectedExecutionException) {
                s.activeSockets.remove(sock)
                s.permits.release()
                closeQuietly(sock)
                break
            } catch (_: Throwable) {
                s.activeSockets.remove(sock)
                s.permits.release()
                closeQuietly(sock)
            }
        }
    }

    private fun discoveryLoop(
        s: Session,
        udp: DatagramSocket,
        responderFn: (ByteArray, ByteArray, ByteArray, ByteArray) -> ByteArray?,
    ) {
        val buf = ByteArray(DISCOVERY_BUF_LEN)
        val pkt = DatagramPacket(buf, buf.size)
        val tcpPort = s.ss.localPort
        var hasReplied = false
        var lastReplyNanos = 0L
        val recentNonces = LinkedHashSet<String>(DISCOVERY_REPLAY_CACHE_SIZE * 2)

        while (running.get() && session === s && !udp.isClosed) {
            pkt.setData(buf, 0, buf.size)
            try {
                udp.receive(pkt)
            } catch (_: Exception) {
                break
            }
            if (!running.get() || session !== s) break
            if (pkt.length != DISCOVERY_REQ_LEN) continue
            val off = pkt.offset
            if (!hasMagic(buf, off, DISCOVERY_REQ_MAGIC)) continue

            val now = System.nanoTime()
            if (hasReplied && now - lastReplyNanos < DISCOVERY_MIN_INTERVAL_NANOS) {
                continue
            }

            val dest = pkt.socketAddress ?: continue
            val pcId = buf.copyOfRange(off + 9, off + 25)
            val nonce = buf.copyOfRange(off + 25, off + 41)
            val nonceKey = nonce.joinToString("") { "%02x".format(it) }
            if (nonceKey in recentNonces) {
                continue
            }
            val tsBytes = buf.copyOfRange(off + 41, off + 49)
            val pcMac = buf.copyOfRange(off + 49, off + 81)
            val remoteIp = (dest as? InetSocketAddress)?.address?.hostAddress
            val mac = try {
                discoveryResponderWithPeer?.invoke(pcId, nonce, tsBytes, pcMac, remoteIp)
                    ?: responderFn(pcId, nonce, tsBytes, pcMac)
            } catch (_: Exception) {
                null
            } ?: continue
            if (mac.size != 32) continue

            if (recentNonces.size >= DISCOVERY_REPLAY_CACHE_SIZE) {
                val iter = recentNonces.iterator()
                if (iter.hasNext()) {
                    iter.next()
                    iter.remove()
                }
            }
            recentNonces.add(nonceKey)

            hasReplied = true
            lastReplyNanos = now
            recordPeer(dest)

            val reply = ByteArray(DISCOVERY_RESP_LEN)
            DISCOVERY_RESP_MAGIC.copyInto(reply, 0)
            reply[9] = ((tcpPort ushr 8) and 0xFF).toByte()
            reply[10] = (tcpPort and 0xFF).toByte()
            mac.copyInto(reply, 11)
            try {
                udp.send(DatagramPacket(reply, reply.size, dest))
            } catch (_: Exception) {
                // 忽略单个回包异常
            }
        }
    }

    private fun handleClient(s: Session, sock: Socket) {
        try {
            sock.use { client ->
                val deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(clientTimeoutMs.toLong())
                client.soTimeout = clientTimeoutMs
                client.tcpNoDelay = true
                val req = ByteArray(BtpProtocol.CHALLENGE_LEN)
                readExactly(client, client.getInputStream(), req, deadlineNanos, clientTimeoutMs)
                if (System.nanoTime() >= deadlineNanos || !running.get() || session !== s) {
                    return
                }
                val remoteIp = (client.remoteSocketAddress as? InetSocketAddress)?.address?.hostAddress
                val resp = responderWithPeer?.invoke(req, remoteIp) ?: responder(req)
                if (resp != null && resp.size in MIN_RESPONSE_LEN..MAX_RESPONSE_LEN && System.nanoTime() < deadlineNanos) {
                    val out = client.getOutputStream()
                    out.write(resp)
                    out.flush()
                }
            }
        } catch (_: Exception) {
            // 忽略单个异常、整体超时或服务停止导致的断开
        } finally {
            s.activeSockets.remove(sock)
            closeQuietly(sock)
            s.permits.release()
        }
    }

    /** 非阻塞停止服务端，立即关闭 TCP/UDP 监听与活动连接，不阻塞主线程。 */
    fun stop() {
        val old: Session?
        synchronized(lifecycleLock) {
            running.set(false)
            old = session
            session = null
        }
        if (old != null) {
            closeQuietly(old.udp)
            old.discoveryThread?.interrupt()
            closeQuietly(old.ss)
            old.acceptThread?.interrupt()
            for (sock in old.activeSockets) {
                closeQuietly(sock)
            }
            old.activeSockets.clear()
            try {
                old.exec.shutdownNow()
            } catch (_: Exception) {
            }
        }
        onStatus?.invoke(false, null)
    }
}
