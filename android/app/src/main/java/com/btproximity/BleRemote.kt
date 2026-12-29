package com.btproximity

import android.bluetooth.BluetoothManager
import android.bluetooth.le.*
import android.content.Context
import android.os.ParcelUuid
import java.nio.ByteBuffer
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

internal class BleCommandSession(
    private val command: RemoteCommand,
    private val auth: PcControlClient.HandshakeAuth,
    private val allowed: () -> Boolean,
) {
    val result = CompletableFuture<RemoteStatusSnapshot>()
    private val frame = ByteArray(PcControlClient.MAX_RESPONSE_BYTES + 36)
    private var size = 0
    private var peer: String? = null
    private var challenge: ByteArray? = null
    private var request: ByteArray? = null
    private val expires = System.nanoTime() + TimeUnit.SECONDS.toNanos(14)

    @Synchronized fun read(address: String, offset: Int): ByteArray? {
        val bytes = request ?: return null
        if (peer != address || offset !in 0..bytes.size || result.isDone ||
            System.nanoTime() >= expires || !allowed()) return null
        return bytes.copyOfRange(offset, bytes.size)
    }

    @Synchronized fun write(address: String, data: ByteArray): Boolean {
        if (result.isDone || System.nanoTime() >= expires || data.size !in 4..20) return false
        val kind = data[0].toInt() and 127
        val offset = (data[1].toInt() and 255) * 256 + (data[2].toInt() and 255)
        val hello = challenge == null
        if (kind != (if (hello) 1 else 2)) return false
        if (hello && offset == 0) { peer = address; size = 0 }
        val limit = if (hello) PcControlClient.SERVER_HELLO_LEN else frame.size
        if (address != peer || size != offset || size + data.size - 3 > limit) return false
        data.copyInto(frame, size, 3)
        size += data.size - 3
        if (data[0] >= 0) return true
        val bytes = frame.copyOf(size)
        size = 0
        if (hello) {
            if (bytes.size != limit || bytes[0] != BtpProtocol.VERSION) return false
            val nonce = bytes.copyOfRange(0, BtpProtocol.CHALLENGE_LEN)
            if (!auth.verifyServerChallenge(nonce, bytes.copyOfRange(nonce.size, bytes.size)) || !allowed()) return false
            val mac = auth.signCommand(command.code, nonce) ?: return false
            request = PcControlClient.buildCommandRequest(command.code, mac)
            challenge = nonce
            return true
        }
        if (bytes.size < 37 || ByteBuffer.wrap(bytes).int != bytes.size - 36) return false
        val json = bytes.copyOfRange(4, bytes.size - 32)
        if (!auth.verifyServerResponse(challenge!!, command.code, json, bytes.takeLast(32).toByteArray())) return false
        val snapshot = PcControlClient.parseSnapshot(json.toString(Charsets.UTF_8)) ?: return false
        return result.complete(snapshot.copy(transport = "蓝牙"))
    }
}

internal object BleRemote {
    val uuid: UUID = UUID.fromString("69ee849a-9120-4a16-a640-3bfdec28f4b8")
    private val active = AtomicReference<BleCommandSession?>()
    fun read(address: String, offset: Int) = active.get()?.read(address, offset)
    fun write(address: String, data: ByteArray) = active.get()?.write(address, data) == true

    fun execute(ctx: Context, cmd: RemoteCommand, auth: PcControlClient.HandshakeAuth,
                allowed: () -> Boolean): RemoteStatusSnapshot {
        fun fail(reason: String) = RemoteStatusSnapshot.failure("局域网不可达，$reason")
        if (!ProximityService.isRunning || !ProximityService.isAdvertising) return fail("请开启手机蓝牙和在场服务")
        val advertiser = ctx.getSystemService(BluetoothManager::class.java)?.adapter?.bluetoothLeAdvertiser
            ?: return fail("蓝牙广播不可用")
        val session = BleCommandSession(cmd, auth, allowed)
        if (!active.compareAndSet(null, session)) return fail("蓝牙遥控忙，请稍后重试")
        val cb = object : AdvertiseCallback() {
            override fun onStartFailure(errorCode: Int) {
                session.result.complete(fail("无法启动蓝牙遥控广播（$errorCode）"))
            }
        }
        try {
            val settings = AdvertiseSettings.Builder().setConnectable(true).setTimeout(14000)
                .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY).build()
            advertiser.startAdvertising(settings, AdvertiseData.Builder().addServiceUuid(ParcelUuid(uuid)).build(), cb)
            return session.result.get(14, TimeUnit.SECONDS)
        } catch (_: Exception) {
            return fail("蓝牙未确认执行结果，请检查电脑状态")
        } finally {
            session.result.cancel(false)
            active.compareAndSet(session, null)
            runCatching { advertiser.stopAdvertising(cb) }
        }
    }
}
