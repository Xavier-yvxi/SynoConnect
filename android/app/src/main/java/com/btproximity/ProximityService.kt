package com.btproximity

import android.Manifest
import android.annotation.SuppressLint
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.*
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.MediaPlayer
import android.media.RingtoneManager
import android.net.Uri
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.ParcelUuid
import android.provider.MediaStore
import android.util.Log
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.btproximity.KeyVault.autoClipboardSync
import com.btproximity.KeyVault.autoSyncScreenshots
import com.btproximity.KeyVault.bgClipboardAutoRelay
import com.btproximity.KeyVault.callDuckingEnabled
import com.btproximity.KeyVault.lastPcInboxSeq
import com.btproximity.KeyVault.lastPcIp
import com.btproximity.KeyVault.lastSeenPcClipboardSeq
import com.btproximity.KeyVault.lowBatteryGuardEnabled
import com.btproximity.KeyVault.lowBatteryThreshold
import com.btproximity.KeyVault.notificationMirrorEnabled
import com.btproximity.KeyVault.p2pEnabled
import com.btproximity.KeyVault.requireUnlocked
import java.io.ByteArrayOutputStream
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/**
 * 前台服务:作为 BLE 外设广播固定 Service UUID,收到 PC 的挑战后用 Keystore 中的密钥应答。
 * 调用前需已授予 BLUETOOTH_ADVERTISE / BLUETOOTH_CONNECT (API 31+) 或 BLUETOOTH / BLUETOOTH_ADMIN (API 26-30)。
 * 绝不在日志中输出任何密钥字节或配对串。
 */
@SuppressLint("MissingPermission")
class ProximityService : Service() {
    @Volatile
    private var gatt: BluetoothGattServer? = null

    @Volatile
    private var p2pServer: P2pChallengeServer? = null

    @Volatile
    private var advertising = false

    @Volatile
    private var destroyed = false

    @Volatile
    private var foregroundStarted = false

    private var receiverRegistered = false
    private var batteryReceiverRegistered = false
    private var clipboardListenerRegistered = false
    @Volatile
    private var clipboardThread: Thread? = null
    private val retryExhaustedAcksRequested = java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile
    private var lastAppliedRemoteClip: String? = null
    @Volatile
    private var lastPushedLocalClip: String? = null
    @Volatile
    private var lastRelayLaunchMs: Long = 0L
    @Volatile
    private var lastStalenessPollMs: Long = 0L
    private val batteryExecutor = Executors.newSingleThreadExecutor()
    private val subscribed: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val authenticatedBleDevices: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val deviceMtu = ConcurrentHashMap<String, Int>()
    private val preparedWrites = ConcurrentHashMap<String, ByteArrayOutputStream>()
    private val preparedWriteUuids = ConcurrentHashMap<String, java.util.UUID>()
    private val notifyLock = Any()

    private val mainHandler = Handler(Looper.getMainLooper())
    private var pendingStartRunnable: Runnable? = null
    private var advRetryRunnable: Runnable? = null
    private var advRetryAttempt = 0
    private val inboxNotificationSeq = java.util.concurrent.atomic.AtomicInteger(0)
    private val lastUnbindNotifyByPc = ConcurrentHashMap<String, Long>()
    private val mirrorStateListener: () -> Unit = { notifyStateChanged() }
    private var ringPlayer: MediaPlayer? = null
    private var savedAlarmVolume: Int = -1
    @Volatile
    private var lastDeviceStatusPushMs: Long = 0L
    private var nextBackgroundPc = 0
    private val backgroundPcPollRunning = java.util.concurrent.atomic.AtomicBoolean(false)
    @Volatile private var confirmedLockReceipt: KeyVault.BindingSnapshot? = null
    @Volatile
    private var torchBlinkThread: Thread? = null
    private var phoneStateReceiverRegistered = false
    private var screenshotObserver: android.database.ContentObserver? = null
    private val screenshotSyncLock = Any()
    @Volatile
    private var lastSyncedScreenshotId: Long = -1L

    private fun cancelPendingStart() {
        pendingStartRunnable?.let { mainHandler.removeCallbacks(it) }
        pendingStartRunnable = null
    }

    private val btStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (destroyed || intent?.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
            when (intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)) {
                BluetoothAdapter.STATE_TURNING_OFF, BluetoothAdapter.STATE_OFF -> {
                    Log.i(TAG, "检测到蓝牙关闭，停止 GATT 与广播")
                    cancelPendingStart()
                    stopBle()
                    lastError = "蓝牙已关闭"
                    updateNotification("蓝牙已关闭，等待重新开启")
                    notifyStateChanged()
                }
                BluetoothAdapter.STATE_ON -> {
                    Log.i(TAG, "检测到蓝牙开启，500ms 后恢复 GATT 与广播")
                    cancelPendingStart()
                    val r = Runnable {
                        pendingStartRunnable = null
                        if (!destroyed && isRunning && hasRequiredBtPermissions(this@ProximityService) &&
                            KeyVault.isPaired(this@ProximityService) && gatt == null
                        ) {
                            lastError = null
                            startGatt()
                        }
                        notifyStateChanged()
                    }
                    pendingStartRunnable = r
                    mainHandler.postDelayed(r, 500L)
                }
            }
        }
    }

    private val batteryReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (destroyed || intent?.action != Intent.ACTION_BATTERY_CHANGED) return
            val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
            val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, 100)
            if (level < 0 || scale <= 0) return
            val pct = ((level * 100f) / scale).toInt().coerceIn(0, 100)
            evaluateBatteryGuard(pct, forceSync = false)
        }
    }

    private val clipboardListener = ClipboardManager.OnPrimaryClipChangedListener {
        if (destroyed || !autoClipboardSync) return@OnPrimaryClipChangedListener
        val text = readLocalClipboardSafely()
        if (text != null) {
            if (!ClipboardSyncFilter.shouldPushLocalClipboard(text, lastAppliedRemoteClip, lastPushedLocalClip)) {
                return@OnPrimaryClipChangedListener
            }
            batteryExecutor.execute {
                syncClipboardOnce(ClipboardSyncClient.OP_PUSH_AND_PULL, text)
            }
            return@OnPrimaryClipChangedListener
        }
        // Android 10+ 后台读取剪贴板被系统拦截时，若用户开启了“后台自动瞬读”，拉起透明 1x1 窗口瞬时获取焦点读取
        if (bgClipboardAutoRelay && KeyVault.isPaired(this)) {
            val now = android.os.SystemClock.elapsedRealtime()
            if (now - lastRelayLaunchMs >= 1200L) {
                lastRelayLaunchMs = now
                try {
                    startActivity(
                        Intent(this, ClipboardRelayActivity::class.java).apply {
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION)
                            putExtra(ClipboardRelayActivity.EXTRA_SHOW_TOAST, false)
                        }
                    )
                } catch (_: Exception) {
                }
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        destroyed = false
        foregroundStarted = false
        isRunning = true
        activeInstance = this
        SynoShareManager.start(this)
        registerBtStateReceiver()
        registerBatteryReceiver()
        registerClipboardObserver()
        registerPhoneStateObserver()
        registerScreenshotObserver()
        RootMirrorClient.addStateListener(mirrorStateListener)
        startClipboardSyncLoop()
        if (notificationMirrorEnabled) {
            SynoNotificationService.requestRebindIfEnabled(applicationContext)
        }
        if (KeyVault.isPaired(this)) {
            Thread({
                KeyVault.discoverPcIp(applicationContext)
            }, "btp-udp-disc-init").apply {
                isDaemon = true
                start()
            }
        }
        notifyStateChanged()
    }

    private fun registerClipboardObserver() {
        if (clipboardListenerRegistered) return
        try {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
            cm.addPrimaryClipChangedListener(clipboardListener)
            clipboardListenerRegistered = true
        } catch (_: Exception) {
        }
    }

    private fun unregisterClipboardObserver() {
        if (!clipboardListenerRegistered) return
        try {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            cm?.removePrimaryClipChangedListener(clipboardListener)
        } catch (_: Exception) {
        } finally {
            clipboardListenerRegistered = false
        }
    }

    private fun readLocalClipboardSafely(): String? {
        return try {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return null
            val clip = cm.primaryClip ?: return null
            if (clip.itemCount <= 0) return null
            clip.getItemAt(0).coerceToText(this)?.toString()?.takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }
    }

    private fun startClipboardSyncLoop() {
        if (clipboardThread != null) return
        val t = Thread({
            while (!destroyed && isRunning) {
                try {
                    val host = KeyVault.resolvePcIp(this) ?: KeyVault.discoverPcIpThrottled(this)
                    if (KeyVault.isPaired(this) && host != null) {
                        pollInterconnectInbox(host)
                        if (autoClipboardSync) {
                            val localClip = readLocalClipboardSafely()
                            if (ClipboardSyncFilter.shouldPushLocalClipboard(localClip, lastAppliedRemoteClip, lastPushedLocalClip)) {
                                syncClipboardOnce(ClipboardSyncClient.OP_PUSH_AND_PULL, localClip)
                            } else {
                                syncClipboardOnce(ClipboardSyncClient.OP_PULL_ONLY, null)
                            }
                        }
                        if (retryExhaustedAcksRequested.getAndSet(false)) retryExhaustedAcksNow()
                    }
                    if (KeyVault.isPaired(this)) {
                        maybePushDeviceStatus(host)
                        maybePollPcLockStaleness()
                    }
                } catch (_: Exception) {
                }
                try {
                    Thread.sleep(clipboardPollIntervalMs(isScreenInteractive()))
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "btp-clip-sync").apply { isDaemon = true }
        clipboardThread = t
        t.start()
    }

    private fun isScreenInteractive(): Boolean = try {
        (getSystemService(Context.POWER_SERVICE) as? PowerManager)?.isInteractive != false
    } catch (_: Exception) {
        true
    }

    private fun stopClipboardSyncLoop() {
        val t = clipboardThread
        clipboardThread = null
        t?.interrupt()
    }

    private val clipboardSyncLock = Any()

    private fun syncClipboardOnce(op: Byte, pushText: String?) = synchronized(clipboardSyncLock) {
        val host = KeyVault.resolvePcIp(this) ?: KeyVault.discoverPcIpThrottled(this) ?: ""
        if (!KeyVault.isPaired(this)) return@synchronized
        val prevRemote = lastAppliedRemoteClip
        val prevPushed = lastPushedLocalClip
        val outcome = ClipboardSyncClient.syncAndApply(
            context = applicationContext,
            host = host,
            op = op,
            textToPush = pushText,
            writeTimeoutMs = 800L,
            beforeWrite = { remoteText ->
                lastAppliedRemoteClip = remoteText
                lastPushedLocalClip = remoteText
            },
            onLateWriteFinished = { ok, remoteText ->
                if (ok) {
                    lastClipboardPreview = remoteText
                    lastClipboardStatus = "已自动同步（电脑 → 手机）"
                } else {
                    if (lastAppliedRemoteClip == remoteText) lastAppliedRemoteClip = prevRemote
                    if (lastPushedLocalClip == remoteText) lastPushedLocalClip = prevPushed
                    lastClipboardStatus = "写入手机剪贴板失败，稍后重试"
                }
                notifyStateChanged()
            },
        )
        val res = outcome.syncResult
        if (res.ok && res.hasRemoteText && res.remoteText != null) {
            if (outcome.appliedRemote) {
                lastClipboardPreview = res.remoteText
                lastClipboardStatus = "已自动同步（电脑 → 手机）"
            } else if (outcome.applyPending) {
                lastClipboardStatus = "正在写入手机剪贴板，结果待确认"
            } else {
                lastAppliedRemoteClip = prevRemote
                lastPushedLocalClip = prevPushed
                lastClipboardStatus = "写入手机剪贴板失败，稍后重试"
            }
            notifyStateChanged()
        } else if (res.ok && res.pending) {
            lastClipboardStatus = res.message ?: "电脑端正在写入剪贴板，结果待确认"
            notifyStateChanged()
        } else if (res.ok && op == ClipboardSyncClient.OP_PUSH_AND_PULL && !pushText.isNullOrEmpty()) {
            lastPushedLocalClip = pushText
            if (lastAppliedRemoteClip != pushText) {
                lastAppliedRemoteClip = null
            }
            lastClipboardPreview = pushText
            lastClipboardStatus = "已自动同步（手机 → 电脑）"
            notifyStateChanged()
        } else if (!res.ok) {
            lastClipboardStatus = res.message ?: "剪贴板同步失败，稍后重试"
            notifyStateChanged()
        }
    }

    private data class DeferredInboxEntry(
        val pcIdB64: String,
        val epoch: Long,
        val item: PcInboxItem,
        var nextRetryMs: Long,
        var attempts: Int,
    )

    private data class PendingFileAck(
        val pcIdB64: String,
        val epoch: Long,
        val fileId: String,
        val ok: Boolean,
        val savedName: String?,
        val error: String?,
        var nextRetryMs: Long = 0L,
        var attempts: Int = 0,
        var exhausted: Boolean = false,
    )

    private enum class AckOutcome { CONFIRMED, PERSISTED_PENDING, PERSIST_FAILED, EXHAUSTED }

    private var inboxFailedSeq: Long = -1L
    private var inboxFailedCount: Int = 0
    private val deferredInboxItems = LinkedHashMap<Long, DeferredInboxEntry>()
    private var deferredLoaded = false
    private val pendingFileAcks = LinkedHashMap<String, PendingFileAck>()
    private var acksLoaded = false
    private val savedInboxFiles = LinkedHashMap<String, String>()
    private var savedFilesLoaded = false

    private fun ensureSavedFilesLoaded() {
        if (savedFilesLoaded) return
        savedFilesLoaded = true
        try {
            val raw = getSharedPreferences("btp_saved_inbox_files", MODE_PRIVATE).getString("files", null) ?: return
            val arr = org.json.JSONArray(raw)
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val key = o.optString("key", "").takeIf { it.isNotBlank() } ?: continue
                val name = o.optString("savedName", "").takeIf { it.isNotBlank() } ?: continue
                savedInboxFiles[key] = name
            }
        } catch (_: Exception) {
        }
    }

    private fun persistSavedInboxFiles(): Boolean {
        return try {
            while (savedInboxFiles.size > 200) {
                val oldest = savedInboxFiles.keys.firstOrNull() ?: break
                savedInboxFiles.remove(oldest)
            }
            val arr = org.json.JSONArray()
            for ((k, v) in savedInboxFiles) {
                arr.put(org.json.JSONObject().put("key", k).put("savedName", v))
            }
            getSharedPreferences("btp_saved_inbox_files", MODE_PRIVATE)
                .edit()
                .putString("files", arr.toString())
                .commit()
        } catch (e: Exception) {
            Log.w(TAG, "persistSavedInboxFiles failed: ${e.message}")
            false
        }
    }

    private fun ensureDeferredLoaded(snap: KeyVault.BindingSnapshot) {
        if (deferredLoaded) return
        deferredLoaded = true
        try {
            val raw = getSharedPreferences("btp_inbox_retry", MODE_PRIVATE).getString("items", null) ?: return
            val arr = org.json.JSONArray(raw)
            val nowMs = android.os.SystemClock.elapsedRealtime()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val seq = o.optLong("seq", -1L)
                val fid = o.optString("fileId", "").takeIf { it.isNotBlank() } ?: continue
                val pcId = o.optString("pcIdB64", "")
                val ep = o.optLong("epoch", snap.epoch)
                if ((pcId.isNotEmpty() && pcId != snap.pcIdB64) || ep != snap.epoch) continue
                val item = PcInboxItem(
                    seq = seq,
                    kind = "file",
                    url = null,
                    fileId = fid,
                    fileName = o.optString("fileName", "").takeIf { it.isNotBlank() },
                    fileSize = o.optLong("fileSize", 0L),
                )
                deferredInboxItems[seq] = DeferredInboxEntry(snap.pcIdB64, ep, item, nowMs, o.optInt("attempts", 1))
            }
        } catch (_: Exception) {
        }
    }

    private fun persistDeferredItems(): Boolean {
        return try {
            val arr = org.json.JSONArray()
            for (d in deferredInboxItems.values) {
                arr.put(
                    org.json.JSONObject()
                        .put("pcIdB64", d.pcIdB64)
                        .put("epoch", d.epoch)
                        .put("seq", d.item.seq)
                        .put("fileId", d.item.fileId)
                        .put("fileName", d.item.fileName ?: "")
                        .put("fileSize", d.item.fileSize)
                        .put("attempts", d.attempts)
                )
            }
            getSharedPreferences("btp_inbox_retry", MODE_PRIVATE)
                .edit()
                .putString("items", arr.toString())
                .commit()
        } catch (_: Exception) {
            false
        }
    }

    private fun ensureAcksLoaded(snap: KeyVault.BindingSnapshot) {
        if (acksLoaded) return
        acksLoaded = true
        try {
            val raw = getSharedPreferences("btp_inbox_acks", MODE_PRIVATE).getString("acks", null) ?: return
            val arr = org.json.JSONArray(raw)
            val nowMs = android.os.SystemClock.elapsedRealtime()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val fid = o.optString("fileId", "").takeIf { it.isNotBlank() } ?: continue
                val pcId = o.optString("pcIdB64", "")
                val ep = o.optLong("epoch", snap.epoch)
                if ((pcId.isNotEmpty() && pcId != snap.pcIdB64) || ep != snap.epoch) continue
                pendingFileAcks[fid] = PendingFileAck(
                    pcIdB64 = snap.pcIdB64,
                    epoch = ep,
                    fileId = fid,
                    ok = o.optBoolean("ok", true),
                    savedName = o.optString("savedName", "").takeIf { it.isNotBlank() },
                    error = o.optString("error", "").takeIf { it.isNotBlank() },
                    nextRetryMs = nowMs,
                    attempts = o.optInt("attempts", 0),
                    exhausted = o.optBoolean("exhausted", false),
                )
            }
            refreshExhaustedAckCount()
        } catch (_: Exception) {
        }
    }

    private fun refreshExhaustedAckCount() {
        exhaustedFileAckCount = pendingFileAcks.values.count { it.exhausted }
    }

    private fun persistPendingAcks(): Boolean {
        refreshExhaustedAckCount()
        return try {
            val arr = org.json.JSONArray()
            for (a in pendingFileAcks.values) {
                arr.put(
                    org.json.JSONObject()
                        .put("pcIdB64", a.pcIdB64)
                        .put("epoch", a.epoch)
                        .put("fileId", a.fileId)
                        .put("ok", a.ok)
                        .put("savedName", a.savedName ?: "")
                        .put("error", a.error ?: "")
                        .put("attempts", a.attempts)
                        .put("exhausted", a.exhausted)
                )
            }
            val ok = getSharedPreferences("btp_inbox_acks", MODE_PRIVATE)
                .edit()
                .putString("acks", arr.toString())
                .commit()
            if (!ok) Log.w(TAG, "persistPendingAcks commit() returned false")
            ok
        } catch (e: Exception) {
            Log.w(TAG, "persistPendingAcks failed: ${e.message}")
            false
        }
    }

    private fun showExhaustedAckNotification(ack: PendingFileAck) {
        val retryIntent = Intent(this, ProximityService::class.java).setAction(ACTION_RETRY_EXHAUSTED_ACKS)
        showInboxNotification(
            "文件接收确认发送失败",
            "文件已保存（${ack.savedName ?: ack.fileId}），但向电脑回传确认失败，点击手动补发",
            retryIntent,
            isServiceIntent = true,
        )
    }

    private fun sendOrQueueFileAck(snap: KeyVault.BindingSnapshot, host: String, ack: PendingFileAck): AckOutcome {
        if (!KeyVault.isBindingCurrent(applicationContext, snap) ||
            ack.pcIdB64 != snap.pcIdB64 ||
            ack.epoch != snap.epoch
        ) {
            pendingFileAcks.remove(ack.fileId)
            persistPendingAcks()
            return AckOutcome.CONFIRMED
        }
        // 先落盘持久化回执，防止首次发送前服务被杀导致回执永久丢失
        pendingFileAcks[ack.fileId] = ack
        val persistedBeforeSend = persistPendingAcks()
        val done = InterconnectClient.ackPcFileSaved(
            applicationContext,
            host,
            ack.fileId,
            ack.ok,
            ack.savedName,
            ack.error,
            binding = snap,
        )
        if (done) {
            pendingFileAcks.remove(ack.fileId)
            persistPendingAcks()
            return AckOutcome.CONFIRMED
        }
        ack.attempts++
        if (ack.attempts >= 20) {
            ack.exhausted = true
            pendingFileAcks[ack.fileId] = ack
            val exhaustedPersisted = persistPendingAcks()
            Log.w(TAG, "File ack exhausted after 20 attempts (retained for manual retry): fileId=${ack.fileId}")
            recordError("有 ${pendingFileAcks.values.count { it.exhausted }} 条文件确认待手动补发")
            showExhaustedAckNotification(ack)
            return if (exhaustedPersisted) AckOutcome.EXHAUSTED
                else if (persistedBeforeSend) AckOutcome.PERSISTED_PENDING
                else AckOutcome.PERSIST_FAILED
        }
        val backoffMs = (30_000L shl (ack.attempts - 1).coerceAtMost(4)).coerceAtMost(600_000L)
        ack.nextRetryMs = android.os.SystemClock.elapsedRealtime() + backoffMs
        pendingFileAcks[ack.fileId] = ack
        val persistedAfterFail = persistPendingAcks()
        return if (persistedBeforeSend || persistedAfterFail) AckOutcome.PERSISTED_PENDING else AckOutcome.PERSIST_FAILED
    }

    private fun retryExhaustedAcksNow() {
        val snap = KeyVault.captureBindingSnapshot(applicationContext) ?: return
        ensureAcksLoaded(snap)
        val host = snap.host.ifEmpty { KeyVault.discoverPcIpThrottledForBinding(applicationContext, snap).orEmpty() }
        val targets = pendingFileAcks.values.filter {
            it.exhausted && it.pcIdB64 == snap.pcIdB64 && it.epoch == snap.epoch
        }
        if (targets.isEmpty()) return
        for (ack in targets) {
            ack.exhausted = false
            ack.attempts = 0
            ack.nextRetryMs = 0L
            sendOrQueueFileAck(snap, host, ack)
        }
        notifyStateChanged()
    }

    private fun handleInboxFileItem(
        snap: KeyVault.BindingSnapshot,
        host: String,
        item: PcInboxItem,
        isDeferredRetry: Boolean = false,
    ): Boolean {
        val fid = item.fileId ?: run {
            Log.w(TAG, "Skipping malformed inbox file item seq=${item.seq} without fileId")
            return true
        }
        ensureSavedFilesLoaded()
        val savedKey = "${snap.pcIdB64}|${snap.epoch}|$fid"
        val existingSavedName = savedInboxFiles[savedKey] ?: recoverSavedInboxFile(savedKey)
        if (existingSavedName != null) {
            // 文件已落盘，仅补发或确认持久化回执，绝不重复下载保存副本
            savedInboxFiles[savedKey] = existingSavedName
            val savedRecordPersisted = persistSavedInboxFiles()
            val existingAck = pendingFileAcks[fid]?.takeIf { it.ok && it.epoch == snap.epoch && it.pcIdB64 == snap.pcIdB64 }
                ?: PendingFileAck(snap.pcIdB64, snap.epoch, fid, true, existingSavedName, null)
            val ackOut = sendOrQueueFileAck(snap, host, existingAck)
            if (savedRecordPersisted) forgetSavedInboxDestination(savedKey)
            return ackOut == AckOutcome.CONFIRMED ||
                (savedRecordPersisted && (ackOut == AckOutcome.PERSISTED_PENDING || ackOut == AckOutcome.EXHAUSTED))
        }

        val tmpDir = java.io.File(cacheDir, "inbox_dl").apply { mkdirs() }
        val labelName = item.fileName ?: "文件"
        var lastProgTick = 0L
        val showProg = item.fileSize > 2 * 1024 * 1024L
        if (showProg) updateDownloadProgressNotification(labelName, 0L, item.fileSize)
        val dlRes = try {
            InterconnectClient.downloadPcFileToFileWithStatus(applicationContext, host, fid, tmpDir, binding = snap) { recv, total ->
                if (showProg) {
                    val now = android.os.SystemClock.elapsedRealtime()
                    if (now - lastProgTick >= 800L) {
                        lastProgTick = now
                        updateDownloadProgressNotification(labelName, recv, total)
                    }
                }
            }
        } finally {
            if (showProg) cancelDownloadProgressNotification()
        }
        return when (dlRes.status) {
            InterconnectClient.PcFileDownloadStatus.GONE -> {
                Log.w(TAG, "Inbox file expired/gone on PC (seq=${item.seq}, fileId=$fid), advancing seq")
                showInboxNotification("文件已过期，需重新发送", labelName, Intent(this, MainActivity::class.java))
                true
            }
            InterconnectClient.PcFileDownloadStatus.TRANSIENT_ERROR -> false
            InterconnectClient.PcFileDownloadStatus.OK -> {
                val file = dlRes.file
                val fname = dlRes.fileName
                if (file == null || fname == null) {
                    false
                } else {
                    if (!KeyVault.isBindingCurrent(applicationContext, snap)) {
                        file.delete()
                        return false
                    }
                    val savedName = try {
                        saveDownloadedFile(savedKey, fname, file)
                    } finally {
                        file.delete()
                    }
                    if (savedName != null) {
                        savedInboxFiles[savedKey] = savedName
                        val savedRecordPersisted = persistSavedInboxFiles()
                        if (savedRecordPersisted) forgetSavedInboxDestination(savedKey)
                        val ackOut = sendOrQueueFileAck(snap, host, PendingFileAck(snap.pcIdB64, snap.epoch, fid, true, savedName, null))
                        val tapIntent = Intent(this, MainActivity::class.java).apply {
                            action = ACTION_OPEN_DOWNLOADS_DIR
                            putExtra(EXTRA_SAVED_FILE_NAME, savedName)
                        }
                        showInboxNotification("收到电脑文件", "已保存到下载/SynoConnect：$savedName", tapIntent)
                        // 仅当电脑已确认，或已保存记录与待发回执均已可靠持久化时才推进收件游标
                        ackOut == AckOutcome.CONFIRMED ||
                            (savedRecordPersisted && (ackOut == AckOutcome.PERSISTED_PENDING || ackOut == AckOutcome.EXHAUSTED))
                    } else {
                        sendOrQueueFileAck(snap, host, PendingFileAck(snap.pcIdB64, snap.epoch, fid, false, fname, "手机端写入下载目录失败"))
                        false
                    }
                }
            }
        }
    }

    private fun receiveLockReceipt(binding: KeyVault.BindingSnapshot, item: PcInboxItem) {
        val ctx = applicationContext
        if (!KeyVault.isBindingCurrent(ctx, binding)) return
        val prefs = ctx.getSharedPreferences("lock_receipt_cursors", MODE_PRIVATE)
        val cursorKey = binding.pcIdB64
        val event = item.fileId?.toLongOrNull() ?: item.seq
        if (event <= prefs.getLong(cursorKey, 0L)) return
        val pcName = KeyVault.listSavedPcs(ctx).firstOrNull { it.pcIdB64 == binding.pcIdB64 }?.name
            ?: KeyVault.activePcDisplayName(ctx)
        val now = System.currentTimeMillis()
        val latestState = pcLockStates[binding.pcIdB64]
        val isRecent = now - event in -5_000L..30_000L
        val superseded = latestState?.let { !it.locked && it.updatedAtMs >= event } == true
        if (isRecent && !superseded) {
            if (!binding.savedProfileOnly) confirmedLockReceipt = binding
            updatePcLockState(true, pcName = pcName, detail = item.url ?: "电脑已锁屏", pcIdB64 = binding.pcIdB64)
        }
        val message = if (isRecent && !superseded) item.url ?: "已收到锁屏回执" else "补收到此前的锁屏回执"
        showInboxNotification("电脑已锁屏", "$pcName · $message", Intent(this, MainActivity::class.java))
        prefs.edit().putLong(cursorKey, event).apply()
    }

    private fun pollInterconnectInbox(host: String) {
        val snap = KeyVault.captureBindingSnapshot(applicationContext, host) ?: return
        ensureDeferredLoaded(snap)
        ensureAcksLoaded(snap)
        ensureSavedFilesLoaded()
        val nowMs = android.os.SystemClock.elapsedRealtime()
        val targetHost = host.ifBlank { snap.host }

        // 先处理正常新收件，避免积压的回执或失败重试拖慢新消息
        val after = KeyVault.getPcInboxSeqForBinding(applicationContext, snap) ?: return
        val items = InterconnectClient.pollPcInbox(applicationContext, targetHost, after, binding = snap)
        for (item in items) {
            if (!KeyVault.isBindingCurrent(applicationContext, snap)) break
            var itemHandled = true
            when (item.kind) {
                "url" -> {
                    val u = item.url ?: continue
                    if (u.startsWith("http://", ignoreCase = true) || u.startsWith("https://", ignoreCase = true)) {
                        showInboxNotification("电脑推送了链接", u, Intent(Intent.ACTION_VIEW, Uri.parse(u)))
                        if (isAppInForeground) {
                            try {
                                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(u)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                            } catch (_: Exception) {
                            }
                        }
                    }
                }
                "ring" -> {
                    startFindPhoneRing()
                }
                "lock_receipt" -> receiveLockReceipt(snap, item)
                "file" -> {
                    itemHandled = handleInboxFileItem(snap, targetHost, item, isDeferredRetry = false)
                }
                "mirror_start" -> {
                    RootMirrorClient.startAsync(applicationContext, targetHost) { status ->
                        Log.i(TAG, "RootMirror: $status")
                        notifyStateChanged()
                    }
                }
                "mirror_stop" -> {
                    RootMirrorClient.stop()
                }
                "open_notif" -> {
                    RootMirrorClient.startAsync(applicationContext, targetHost) { status ->
                        Log.i(TAG, "RootMirror(notif): $status")
                        notifyStateChanged()
                    }
                    SynoNotificationService.openNotificationByKey(applicationContext, item.url, item.fileName)
                }
            }
            if (!itemHandled) {
                if (inboxFailedSeq == item.seq) {
                    inboxFailedCount++
                } else {
                    inboxFailedSeq = item.seq
                    inboxFailedCount = 1
                }
                if (inboxFailedCount < 3) {
                    break
                }
                Log.w(TAG, "Inbox item seq=${item.seq} failed $inboxFailedCount times, deferring for persistent retry to unblock queue")
                if (item.kind == "file" && !deferredInboxItems.containsKey(item.seq)) {
                    deferredInboxItems[item.seq] = DeferredInboxEntry(snap.pcIdB64, snap.epoch, item, nowMs + 30_000L, inboxFailedCount)
                }
                if (item.kind == "file" && !persistDeferredItems()) break
                val label = item.fileName ?: item.kind
                showInboxNotification("接收电脑内容暂缓重试", "请检查存储权限或网络，稍后将自动重试：$label", Intent(this, MainActivity::class.java))
                inboxFailedSeq = -1L
                inboxFailedCount = 0
            } else if (inboxFailedSeq == item.seq) {
                inboxFailedSeq = -1L
                inboxFailedCount = 0
            }
            // 原子校验配对身份与代次并提交收件游标（即使同一 pcId 重新配对也会因 epoch 不同而拒绝覆盖）
            if (!KeyVault.advancePcInboxSeqForBinding(applicationContext, snap, item.seq)) {
                break
            }
        }

        if (!KeyVault.isBindingCurrent(applicationContext, snap)) return

        // 每轮最多补发 2 条未耗尽的到期回执、重试 1 条到期失败文件
        if (pendingFileAcks.isNotEmpty()) {
            val dueAcks = pendingFileAcks.values.filter {
                !it.exhausted && it.nextRetryMs <= nowMs && it.pcIdB64 == snap.pcIdB64 && it.epoch == snap.epoch
            }.take(2)
            for (ack in dueAcks) {
                if (!KeyVault.isBindingCurrent(applicationContext, snap)) break
                sendOrQueueFileAck(snap, targetHost, ack)
            }
        }

        if (deferredInboxItems.isNotEmpty() && KeyVault.isBindingCurrent(applicationContext, snap)) {
            val dueDeferred = deferredInboxItems.values.firstOrNull {
                it.nextRetryMs <= nowMs && it.pcIdB64 == snap.pcIdB64 && it.epoch == snap.epoch
            }
            if (dueDeferred != null) {
                if (handleInboxFileItem(snap, targetHost, dueDeferred.item, isDeferredRetry = true)) {
                    deferredInboxItems.remove(dueDeferred.item.seq)
                } else {
                    dueDeferred.attempts++
                    dueDeferred.nextRetryMs = nowMs + 30_000L
                }
                persistDeferredItems()
            }
        }
    }

    private fun updateDownloadProgressNotification(fileName: String, received: Long, total: Long) {
        try {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            val progCh = "btp_inbox_prog"
            nm.createNotificationChannel(
                NotificationChannel(progCh, "文件接收进度", NotificationManager.IMPORTANCE_LOW)
            )
            val pct = if (total > 0L) ((received * 100L) / total).toInt().coerceIn(0, 100) else 0
            val n = Notification.Builder(this, progCh)
                .setContentTitle("正在接收电脑文件：$fileName")
                .setContentText(if (total > 0L) "$pct% (${received / 1024 / 1024} / ${total / 1024 / 1024} MB)" else "已接收 ${received / 1024} KB")
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setProgress(100, pct, total <= 0L)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .build()
            nm.notify(INBOX_NOTIFICATION_BASE - 1, n)
        } catch (_: Exception) {}
    }

    private fun cancelDownloadProgressNotification() {
        try { getSystemService(NotificationManager::class.java)?.cancel(INBOX_NOTIFICATION_BASE - 1) } catch (_: Exception) {}
    }

    private fun savedInboxDestinations() = getSharedPreferences("btp_inbox_destinations", MODE_PRIVATE)

    private fun forgetSavedInboxDestination(key: String) {
        savedInboxDestinations().edit().remove(key).commit()
    }

    private fun recoverSavedInboxFile(key: String): String? {
        val destination = savedInboxDestinations().getString(key, null) ?: return null
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                contentResolver.query(
                    Uri.parse(destination),
                    arrayOf(MediaStore.MediaColumns.DISPLAY_NAME, MediaStore.MediaColumns.IS_PENDING),
                    null, null, null,
                )?.use { cursor -> if (cursor.moveToFirst() && cursor.getInt(1) == 0) cursor.getString(0) else null }
            } else {
                java.io.File(destination).takeIf { it.isFile }?.name
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun saveDownloadedFile(key: String, rawName: String, sourceFile: java.io.File): String? {
        val safeName = rawName.replace(Regex("[\\\\/:*?\"<>|]"), "_").trimEnd('.', ' ')
            .takeUnless { it.isBlank() || it == "." || it == ".." } ?: "syno_file.bin"
        val destinations = savedInboxDestinations()
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                val pendingUri = destinations.getString(key, null)?.let(Uri::parse)?.let { uri ->
                    contentResolver.query(uri, arrayOf(MediaStore.MediaColumns.IS_PENDING), null, null, null)
                        ?.use { cursor ->
                            if (!cursor.moveToFirst()) null
                            else if (cursor.getInt(0) == 1) uri
                            else return recoverSavedInboxFile(key)
                        }
                }
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                    put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/SynoConnect")
                    put(MediaStore.MediaColumns.IS_PENDING, 1)
                }
                val uri = pendingUri ?: contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return null
                if (!destinations.edit().putString(key, uri.toString()).commit()) {
                    if (pendingUri == null) contentResolver.delete(uri, null, null)
                    return null
                }
                try {
                    contentResolver.openOutputStream(uri, "wt")?.use { out ->
                        sourceFile.inputStream().use { input -> input.copyTo(out, 64 * 1024) }
                    } ?: run {
                        contentResolver.delete(uri, null, null)
                        forgetSavedInboxDestination(key)
                        return null
                    }
                    var actualName = safeName
                    contentResolver.query(uri, arrayOf(MediaStore.MediaColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                        if (c.moveToFirst()) c.getString(0)?.takeIf { it.isNotBlank() }?.let { actualName = it }
                    }
                    val published = contentResolver.update(uri, ContentValues().apply {
                        put(MediaStore.MediaColumns.IS_PENDING, 0)
                    }, null, null)
                    actualName.takeIf { published == 1 }
                } catch (e: Exception) {
                    try { contentResolver.delete(uri, null, null) } catch (_: Exception) {}
                    forgetSavedInboxDestination(key)
                    throw e
                }
            } else {
                if (checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                    showInboxNotification(
                        "缺少存储写入权限",
                        "Android 8/9 保存文件需要存储权限，请点击打开应用授权",
                        Intent(this, MainActivity::class.java)
                    )
                    return null
                }
                @Suppress("DEPRECATION")
                val dir = java.io.File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "SynoConnect")
                dir.mkdirs()
                var dst = destinations.getString(key, null)?.let { java.io.File(it) } ?: java.io.File(dir, safeName)
                if (dst.exists()) {
                    val dot = safeName.lastIndexOf('.')
                    val stem = if (dot > 0) safeName.substring(0, dot) else safeName
                    val ext = if (dot > 0) safeName.substring(dot) else ""
                    dst = java.io.File(dir, "${stem}_${java.util.UUID.randomUUID()}$ext")
                }
                if (!destinations.edit().putString(key, dst.absolutePath).commit()) return null
                val part = java.io.File(dir, ".syno-${key.substringAfterLast('|')}.part")
                try {
                    sourceFile.inputStream().use { input ->
                        part.outputStream().use { out -> input.copyTo(out, 64 * 1024) }
                    }
                    java.nio.file.Files.move(part.toPath(), dst.toPath(), java.nio.file.StandardCopyOption.ATOMIC_MOVE)
                } finally {
                    part.delete()
                }
                dst.name
            }
        } catch (e: Exception) {
            Log.w(TAG, "保存电脑文件失败: ${e.message}")
            null
        }
    }

    private fun startFindPhoneRing() {
        mainHandler.post {
            stopFindPhoneRingInternal(notify = false)
            try {
                val am = getSystemService(Context.AUDIO_SERVICE) as? AudioManager
                if (am != null) {
                    savedAlarmVolume = am.getStreamVolume(AudioManager.STREAM_ALARM)
                    val maxVol = am.getStreamMaxVolume(AudioManager.STREAM_ALARM)
                    am.setStreamVolume(AudioManager.STREAM_ALARM, maxVol, 0)
                }
                val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
                    ?: RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
                val player = MediaPlayer().apply {
                    setAudioAttributes(
                        AudioAttributes.Builder()
                            .setUsage(AudioAttributes.USAGE_ALARM)
                            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                            .build()
                    )
                    setDataSource(applicationContext, uri)
                    isLooping = true
                    prepare()
                    start()
                }
                ringPlayer = player
                isRinging = true
                startTorchStrobe()
                showRingingNotification()
                notifyStateChanged()
            } catch (e: Exception) {
                Log.w(TAG, "查找手机响铃失败: ${e.message}")
                stopFindPhoneRingInternal(notify = true)
            }
        }
    }

    private fun stopFindPhoneRing() {
        mainHandler.post {
            stopFindPhoneRingInternal(notify = true)
        }
    }

    private fun stopFindPhoneRingInternal(notify: Boolean) {
        stopTorchStrobe()
        try {
            ringPlayer?.let { p ->
                try { if (p.isPlaying) p.stop() } catch (_: Exception) {}
                try { p.release() } catch (_: Exception) {}
            }
        } catch (_: Exception) {
        } finally {
            ringPlayer = null
        }

        if (savedAlarmVolume >= 0) {
            try {
                val am = getSystemService(Context.AUDIO_SERVICE) as? AudioManager
                am?.setStreamVolume(AudioManager.STREAM_ALARM, savedAlarmVolume, 0)
            } catch (_: Exception) {}
            savedAlarmVolume = -1
        }

        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm?.cancel(RING_NOTIFICATION_ID)
        } catch (_: Exception) {}

        isRinging = false
        if (notify) notifyStateChanged()
    }

    private fun startTorchStrobe() {
        stopTorchStrobe()
        val t = Thread({
            val cm = getSystemService(Context.CAMERA_SERVICE) as? android.hardware.camera2.CameraManager ?: return@Thread
            val camId = try {
                cm.cameraIdList.firstOrNull { id ->
                    cm.getCameraCharacteristics(id)
                        .get(android.hardware.camera2.CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
                }
            } catch (_: Exception) { null } ?: return@Thread
            var on = false
            try {
                while (!Thread.currentThread().isInterrupted && isRinging && !destroyed) {
                    on = !on
                    try { cm.setTorchMode(camId, on) } catch (_: Exception) { break }
                    Thread.sleep(320)
                }
            } catch (_: InterruptedException) {
            } finally {
                try { cm.setTorchMode(camId, false) } catch (_: Exception) {}
            }
        }, "btp-torch-strobe").apply { isDaemon = true }
        torchBlinkThread = t
        t.start()
    }

    private fun stopTorchStrobe() {
        val t = torchBlinkThread
        torchBlinkThread = null
        t?.interrupt()
    }

    private fun maybePushDeviceStatus(host: String?) {
        val now = System.currentTimeMillis()
        if (now - lastDeviceStatusPushMs < 30_000L) return
        lastDeviceStatusPushMs = now
        try {
            val bm = getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
            val pct = bm?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1
            val statusIntent = registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            val plugged = statusIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
            val charging = plugged != 0
            val ssid = readCurrentWifiSsid()
            if (pct >= 0 && !host.isNullOrBlank()) {
                InterconnectClient.sendDeviceStatus(
                    context = applicationContext,
                    host = host,
                    batteryPct = pct,
                    isCharging = charging,
                    wifiSsid = ssid,
                    deviceName = Build.MODEL,
                )
            }
            val inactive = KeyVault.listSavedPcs(applicationContext).filter { !it.unboundByPc }
                .mapNotNull { KeyVault.captureBindingSnapshotForPc(applicationContext, it) }
                .filter { it.savedProfileOnly }
            if (inactive.isNotEmpty()) {
                nextBackgroundPc %= inactive.size
                val target = inactive[nextBackgroundPc++]
                if (backgroundPcPollRunning.compareAndSet(false, true)) {
                    kotlin.concurrent.thread(name = "SynoBackgroundPc", isDaemon = true) {
                        try {
                            val ctx = applicationContext
                            var address = target.host
                            val first = if (address.isBlank()) null else
                                InterconnectClient.sendDeviceStatus(ctx, address, pct, charging, ssid, Build.MODEL, target)
                            if (first?.ok != true) {
                                val discovered = KeyVault.discoverPcIpThrottledForBinding(ctx, target)
                                if (!discovered.isNullOrBlank() && discovered != address) {
                                    address = discovered
                                    InterconnectClient.sendDeviceStatus(ctx, address, pct, charging, ssid, Build.MODEL, target)
                                }
                            }
                            if (address.isBlank() || !KeyVault.isBindingCurrent(ctx, target)) return@thread
                            val after = ctx.getSharedPreferences("lock_receipt_cursors", MODE_PRIVATE)
                                .getLong(target.pcIdB64, 0L)
                            val receipts = InterconnectClient.pollPcInbox(ctx, address, 0L, binding = target, lockReceiptAfter = after)
                            receipts.filter { it.kind == "lock_receipt" }.forEach { receiveLockReceipt(target, it) }
                        } finally {
                            backgroundPcPollRunning.set(false)
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    @Suppress("DEPRECATION")
    private fun readCurrentWifiSsid(): String? = try {
        val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as? android.net.wifi.WifiManager
        val raw = wm?.connectionInfo?.ssid?.trim()?.trim('"')
        if (raw.isNullOrBlank() || raw.equals("<unknown ssid>", ignoreCase = true)) null else raw
    } catch (_: Exception) {
        null
    }

    private val phoneStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (destroyed || !applicationContext.callDuckingEnabled) return
            if (intent?.action != android.telephony.TelephonyManager.ACTION_PHONE_STATE_CHANGED) return
            val stateExtra = intent.getStringExtra(android.telephony.TelephonyManager.EXTRA_STATE) ?: return
            val mapped = when (stateExtra) {
                android.telephony.TelephonyManager.EXTRA_STATE_RINGING -> "ringing"
                android.telephony.TelephonyManager.EXTRA_STATE_OFFHOOK -> "offhook"
                else -> "idle"
            }
            val host = KeyVault.resolvePcIp(applicationContext) ?: return
            if (!KeyVault.isPaired(applicationContext)) return
            Thread({
                InterconnectClient.sendCallState(applicationContext, host, mapped)
            }, "btp-call-duck").apply { isDaemon = true }.start()
        }
    }

    private fun registerPhoneStateObserver() {
        if (phoneStateReceiverRegistered) return
        try {
            val filter = IntentFilter(android.telephony.TelephonyManager.ACTION_PHONE_STATE_CHANGED)
            ContextCompat.registerReceiver(this, phoneStateReceiver, filter, ContextCompat.RECEIVER_EXPORTED)
            phoneStateReceiverRegistered = true
        } catch (_: Exception) {
        }
    }

    private fun unregisterPhoneStateObserver() {
        if (!phoneStateReceiverRegistered) return
        try { unregisterReceiver(phoneStateReceiver) } catch (_: Exception) {}
        phoneStateReceiverRegistered = false
    }

    private fun registerScreenshotObserver() {
        if (screenshotObserver != null) return
        val obs = object : android.database.ContentObserver(mainHandler) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                if (destroyed || !applicationContext.autoSyncScreenshots) return
                batteryExecutor.execute {
                    syncLatestScreenshotIfNew()
                }
            }
        }
        try {
            contentResolver.registerContentObserver(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, true, obs)
            screenshotObserver = obs
        } catch (_: Exception) {
        }
    }

    private fun unregisterScreenshotObserver() {
        val obs = screenshotObserver ?: return
        screenshotObserver = null
        try { contentResolver.unregisterContentObserver(obs) } catch (_: Exception) {}
    }

    private fun syncLatestScreenshotIfNew() {
        synchronized(screenshotSyncLock) {
            if (destroyed || !applicationContext.autoSyncScreenshots) return
            val host = KeyVault.resolvePcIp(applicationContext) ?: return
            if (!KeyVault.isPaired(applicationContext)) return
        val projection = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            arrayOf(
                MediaStore.Images.Media._ID,
                MediaStore.Images.Media.DISPLAY_NAME,
                MediaStore.Images.Media.RELATIVE_PATH,
                MediaStore.Images.Media.DATE_ADDED,
                MediaStore.MediaColumns.IS_PENDING,
            )
        } else {
            arrayOf(
                MediaStore.Images.Media._ID,
                MediaStore.Images.Media.DISPLAY_NAME,
                MediaStore.Images.Media.RELATIVE_PATH,
                MediaStore.Images.Media.DATE_ADDED,
            )
        }
        val selection = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            "${MediaStore.MediaColumns.IS_PENDING} = 0"
        } else {
            null
        }
        try {
            contentResolver.query(
                MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
                projection,
                selection,
                null,
                "${MediaStore.Images.Media.DATE_ADDED} DESC",
            )?.use { c ->
                if (!c.moveToFirst()) return
                val id = c.getLong(0)
                val name = c.getString(1) ?: "screenshot.png"
                val relPath = c.getString(2) ?: ""
                val addedSec = c.getLong(3)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && c.getInt(4) != 0) return
                if (id == lastSyncedScreenshotId) return
                val ageSec = (System.currentTimeMillis() / 1000L) - addedSec
                if (ageSec > 20) return
                if (!relPath.contains("Screenshot", ignoreCase = true) &&
                    !name.contains("Screenshot", ignoreCase = true) &&
                    !name.contains("截屏")
                ) return

                val imgUri = android.content.ContentUris.withAppendedId(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, id)
                val rawBytes = contentResolver.openInputStream(imgUri)?.use { it.readBytes() } ?: return
                if (rawBytes.isEmpty() || rawBytes.size > 12 * 1024 * 1024) return
                lastSyncedScreenshotId = id
                InterconnectClient.sendClipboardImage(applicationContext, host, name, rawBytes)
            }
        } catch (_: Exception) {
        }
        }
    }

    private fun showRingingNotification() {
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(RING_CHANNEL, "查找手机响铃", NotificationManager.IMPORTANCE_HIGH).apply {
                    setSound(null, null)
                }
            )
            val stopIntent = Intent(this, ProximityService::class.java).setAction(ACTION_STOP_RING)
            val stopPi = PendingIntent.getService(
                this,
                3,
                stopIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val action = Notification.Action.Builder(
                android.R.drawable.ic_media_pause,
                "停止响铃",
                stopPi
            ).build()
            val n = Notification.Builder(this, RING_CHANNEL)
                .setContentTitle("正在查找手机（最大音量外放）")
                .setContentText("点击「停止响铃」或此通知即可关闭铃声并恢复原音量")
                .setSmallIcon(android.R.drawable.ic_lock_idle_alarm)
                .setOngoing(true)
                .setContentIntent(stopPi)
                .addAction(action)
                .build()
            nm.notify(RING_NOTIFICATION_ID, n)
        } catch (_: Exception) {}
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            Log.i(TAG, "收到停止指令")
            stopSelf()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_SYNC_P2P) {
            if (!foregroundStarted || destroyed) {
                stopSelf()
                return START_NOT_STICKY
            }
            if (KeyVault.isPaired(this)) {
                syncP2p()
                notifyStateChanged()
            }
            return START_STICKY
        }
        if (intent?.action == ACTION_SYNC_BATTERY_GUARD) {
            if (!foregroundStarted || destroyed) {
                stopSelf()
                return START_NOT_STICKY
            }
            val pct = currentBatteryPercent ?: readCurrentBatteryPercent()
            if (pct != null) {
                evaluateBatteryGuard(pct, forceSync = true)
            }
            return START_STICKY
        }
        if (intent?.action == ACTION_STOP_RING) {
            stopFindPhoneRing()
            if (!isRunning) {
                stopSelf()
                return START_NOT_STICKY
            }
            return START_STICKY
        }
        if (intent?.action == ACTION_RETRY_EXHAUSTED_ACKS) {
            if (!foregroundStarted || destroyed) {
                stopSelf()
                return START_NOT_STICKY
            }
            retryExhaustedAcksRequested.set(true)
            return START_STICKY
        }
        if (intent?.action == ACTION_SYNC_CLIPBOARD) {
            if (!foregroundStarted || destroyed) {
                stopSelf()
                return START_NOT_STICKY
            }
            val text = intent.getStringExtra(EXTRA_CLIPBOARD_TEXT)
            batteryExecutor.execute {
                val shouldPush = ClipboardSyncFilter.shouldPushLocalClipboard(text, lastAppliedRemoteClip, lastPushedLocalClip)
                val op = if (shouldPush) ClipboardSyncClient.OP_PUSH_AND_PULL else ClipboardSyncClient.OP_PULL_ONLY
                syncClipboardOnce(op, if (shouldPush) text else null)
            }
            return START_STICKY
        }
        if (!startForegroundCompat()) {
            isRunning = false
            notifyStateChanged()
            stopSelf()
            return START_NOT_STICKY
        }
        foregroundStarted = true
        isRunning = true
        if (!hasRequiredBtPermissions(this)) {
            Log.w(TAG, "缺少蓝牙权限，不启动广播")
            lastError = "缺少蓝牙权限"
            updateNotification("缺少蓝牙权限，请在应用内授权")
            isRunning = false
            notifyStateChanged()
            stopSelf()
            return START_NOT_STICKY
        }
        if (!KeyVault.isPaired(this)) {
            Log.w(TAG, "未配对,不启动广播")
            lastError = "未配对"
            isRunning = false
            notifyStateChanged()
            stopSelf()
            return START_NOT_STICKY
        }
        lastError = null
        if (gatt == null) startGatt()
        syncP2p()
        notifyStateChanged()
        return START_STICKY
    }

    private fun registerBtStateReceiver() {
        if (receiverRegistered) return
        val filter = IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(btStateReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(btStateReceiver, filter)
            }
            receiverRegistered = true
        } catch (e: Exception) {
            Log.e(TAG, "注册蓝牙状态监听失败: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun unregisterBtStateReceiver() {
        if (!receiverRegistered) return
        try {
            unregisterReceiver(btStateReceiver)
        } catch (_: IllegalArgumentException) {
        } finally {
            receiverRegistered = false
        }
    }

    private fun registerBatteryReceiver() {
        if (batteryReceiverRegistered) return
        val filter = IntentFilter(Intent.ACTION_BATTERY_CHANGED)
        try {
            val sticky = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(batteryReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(batteryReceiver, filter)
            }
            batteryReceiverRegistered = true
            sticky?.let {
                val level = it.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
                val scale = it.getIntExtra(BatteryManager.EXTRA_SCALE, 100)
                if (level >= 0 && scale > 0) {
                    evaluateBatteryGuard(((level * 100f) / scale).toInt().coerceIn(0, 100), forceSync = false)
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "注册电量监听失败: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun unregisterBatteryReceiver() {
        if (!batteryReceiverRegistered) return
        try {
            unregisterReceiver(batteryReceiver)
        } catch (_: IllegalArgumentException) {
        } finally {
            batteryReceiverRegistered = false
        }
    }

    private fun readCurrentBatteryPercent(): Int? {
        val bm = getSystemService(Context.BATTERY_SERVICE) as? BatteryManager ?: return null
        val pct = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        return if (pct in 0..100) pct else null
    }

    private fun showPcUnboundNotification(pcName: String) {
        try {
            val nm = getSystemService(NotificationManager::class.java) ?: return
            nm.createNotificationChannel(
                NotificationChannel(INBOX_CHANNEL, "电脑推送（链接 / 文件）", NotificationManager.IMPORTANCE_HIGH)
            )
            val tapIntent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            }
            val pi = PendingIntent.getActivity(
                this,
                901,
                tapIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val n = Notification.Builder(this, INBOX_CHANNEL)
                .setContentTitle("设备已解绑提醒")
                .setContentText("电脑「$pcName」已解除与本机的绑定，靠近解锁已暂停。点击重新扫码配对。")
                .setStyle(Notification.BigTextStyle().bigText("电脑「$pcName」已解除与本机的绑定，靠近解锁与互联已暂停。如需继续使用请点击打开应用重新扫码配对。"))
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setAutoCancel(true)
                .setContentIntent(pi)
                .build()
            nm.notify(INBOX_NOTIFICATION_BASE - 2, n)
        } catch (_: Exception) {}
    }

    private fun showInboxNotification(
        title: String,
        text: String,
        tapIntent: Intent?,
        isServiceIntent: Boolean = false,
    ) {
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(INBOX_CHANNEL, "电脑推送（链接 / 文件）", NotificationManager.IMPORTANCE_HIGH)
            )
            val b = Notification.Builder(this, INBOX_CHANNEL)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text))
                .setSmallIcon(android.R.drawable.stat_sys_download_done)
                .setAutoCancel(true)
            if (tapIntent != null) {
                val pi = if (isServiceIntent) {
                    PendingIntent.getService(
                        this,
                        inboxNotificationSeq.get(),
                        tapIntent,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                    )
                } else {
                    PendingIntent.getActivity(
                        this,
                        inboxNotificationSeq.get(),
                        tapIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                    )
                }
                b.setContentIntent(pi)
            }
            // 每条推送独立 ID，避免连续推送互相覆盖，也不再占用「低电量提醒」通知
            nm.notify(INBOX_NOTIFICATION_BASE + (inboxNotificationSeq.getAndIncrement() and 0xFF), b.build())
        } catch (e: Exception) {
            Log.w(TAG, "发送推送通知失败: ${e.javaClass.simpleName}")
        }
    }

    private fun showBatteryAlertNotification(title: String, text: String) {
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(BATTERY_CHANNEL, "低电量保护提醒", NotificationManager.IMPORTANCE_HIGH)
            )
            val n = Notification.Builder(this, BATTERY_CHANNEL)
                .setContentTitle(title)
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setAutoCancel(true)
                .build()
            nm.notify(BATTERY_NOTIFICATION_ID, n)
        } catch (e: Exception) {
            Log.w(TAG, "发送低电量通知失败: ${e.javaClass.simpleName}")
        }
    }

    private fun sendBatteryCommandToPc(cmd: RemoteCommand) {
        val host = KeyVault.resolvePcIp(this).orEmpty()
        if (!KeyVault.isPaired(this)) return
        val appCtx = applicationContext
        batteryExecutor.execute {
            try {
                val snap = PcControlClient.execute(appCtx, host, cmd)
                if (!snap.ok) {
                    Log.w(TAG, "同步低电量保护状态失败(${cmd.wireName}): ${snap.message}")
                }
            } catch (e: Exception) {
                Log.w(TAG, "同步低电量保护状态异常(${cmd.wireName}): ${e.javaClass.simpleName}")
            }
        }
    }

    private fun evaluateBatteryGuard(pct: Int, forceSync: Boolean) {
        currentBatteryPercent = pct
        val enabled = lowBatteryGuardEnabled
        val threshold = lowBatteryThreshold
        if (!enabled) {
            if (lowBatteryLockPaused) {
                lowBatteryLockPaused = false
                sendBatteryCommandToPc(RemoteCommand.LOW_BATTERY_RESUME)
            }
            notifyStateChanged()
            return
        }

        if (pct <= threshold) {
            if (!lowBatteryLockPaused) {
                lowBatteryLockPaused = true
                showBatteryAlertNotification(
                    "低电量提醒（当前 $pct%）",
                    "手机电量低于阈值 $threshold%，已自动暂停电脑断联后锁屏"
                )
                sendBatteryCommandToPc(RemoteCommand.LOW_BATTERY_PAUSE)
            } else if (forceSync) {
                sendBatteryCommandToPc(RemoteCommand.LOW_BATTERY_PAUSE)
            }
        } else {
            if (lowBatteryLockPaused) {
                lowBatteryLockPaused = false
                showBatteryAlertNotification(
                    "电量已恢复（当前 $pct%）",
                    "已超过阈值 $threshold%，已自动恢复电脑断联后锁屏"
                )
                sendBatteryCommandToPc(RemoteCommand.LOW_BATTERY_RESUME)
            } else if (forceSync) {
                sendBatteryCommandToPc(RemoteCommand.LOW_BATTERY_RESUME)
            }
        }
        notifyStateChanged()
    }

    private fun buildNotification(text: String): Notification {
        val openMainIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openMainPi = PendingIntent.getActivity(
            this,
            201,
            openMainIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val syncIntent = Intent(this, ClipboardRelayActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION)
            putExtra(ClipboardRelayActivity.EXTRA_SHOW_TOAST, true)
        }
        val syncPi = PendingIntent.getActivity(
            this,
            202,
            syncIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val syncAction = Notification.Action.Builder(
            android.R.drawable.ic_menu_share,
            "同步剪贴板",
            syncPi
        ).build()
        return Notification.Builder(this, CHANNEL)
            .setContentTitle("SynoConnect 运行中")
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentIntent(openMainPi)
            .setOngoing(true)
            .addAction(syncAction)
            .build()
    }

    private fun startForegroundCompat(): Boolean {
        return try {
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, "BtProximity", NotificationManager.IMPORTANCE_LOW)
            )
            val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
            } else {
                0
            }
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                buildNotification("正在初始化蓝牙广播…"),
                fgsType
            )
            true
        } catch (e: SecurityException) {
            Log.e(TAG, "启动前台服务缺少权限: ${e.message}")
            lastError = "缺少蓝牙权限，无法启动前台服务"
            false
        } catch (e: Exception) {
            Log.e(TAG, "启动前台服务失败: ${e.javaClass.simpleName}: ${e.message}")
            lastError = "前台服务启动失败: ${e.javaClass.simpleName}"
            false
        }
    }

    private fun updateNotification(text: String) {
        if (destroyed || !isRunning || !foregroundStarted) return
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm.notify(NOTIFICATION_ID, buildNotification(text))
        } catch (e: Exception) {
            Log.w(TAG, "更新通知失败: ${e.javaClass.simpleName}")
        }
    }

    private fun bluetoothAdapter(): BluetoothAdapter? =
        (getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter

    private fun isBluetoothEnabled(adapter: BluetoothAdapter): Boolean? = try {
        adapter.isEnabled
    } catch (e: SecurityException) {
        Log.e(TAG, "检查蓝牙开关缺少权限: ${e.message}")
        lastError = "缺少蓝牙权限"
        updateNotification("缺少蓝牙权限，请在应用内授权")
        notifyStateChanged()
        null
    } catch (e: Exception) {
        Log.e(TAG, "检查蓝牙开关异常: ${e.javaClass.simpleName}: ${e.message}")
        lastError = "蓝牙状态异常: ${e.javaClass.simpleName}"
        notifyStateChanged()
        null
    }

    private fun startGatt() {
        if (destroyed) return
        val mgr = getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = mgr?.adapter
        if (adapter == null) {
            lastError = "设备无蓝牙适配器"
            updateNotification("设备不支持蓝牙")
            notifyStateChanged()
            return
        }
        val enabled = isBluetoothEnabled(adapter) ?: return
        if (!enabled) {
            Log.w(TAG, "蓝牙未开启，等待开启后自动恢复")
            lastError = "蓝牙未开启"
            updateNotification("蓝牙未开启，等待开启后自动广播")
            notifyStateChanged()
            return
        }
        val server = try {
            mgr.openGattServer(this, callback)
        } catch (e: SecurityException) {
            Log.e(TAG, "openGattServer 缺少权限: ${e.message}")
            lastError = "缺少蓝牙权限"
            updateNotification("缺少蓝牙权限，请在应用内授权")
            notifyStateChanged()
            return
        } catch (e: Exception) {
            Log.e(TAG, "openGattServer 异常: ${e.javaClass.simpleName}: ${e.message}")
            lastError = "GATT 启动异常: ${e.javaClass.simpleName}"
            updateNotification("GATT 服务启动失败")
            notifyStateChanged()
            return
        }
        if (server == null) {
            Log.e(TAG, "openGattServer 失败(返回 null)")
            lastError = "openGattServer 失败"
            updateNotification("GATT 服务创建失败")
            notifyStateChanged()
            return
        }
        gatt = server

        val svc = BluetoothGattService(BtpProtocol.SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        svc.addCharacteristic(
            BluetoothGattCharacteristic(
                BtpProtocol.CHALLENGE_UUID,
                BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
                BluetoothGattCharacteristic.PERMISSION_WRITE
            )
        )
        val resp = BluetoothGattCharacteristic(
            BtpProtocol.RESPONSE_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ
        )
        resp.addDescriptor(
            BluetoothGattDescriptor(
                BtpProtocol.CCCD_UUID,
                BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE
            )
        )
        svc.addCharacteristic(resp)
        svc.addCharacteristic(
            BluetoothGattCharacteristic(
                BtpProtocol.IP_SYNC_UUID,
                BluetoothGattCharacteristic.PROPERTY_READ or BluetoothGattCharacteristic.PROPERTY_WRITE,
                BluetoothGattCharacteristic.PERMISSION_READ or BluetoothGattCharacteristic.PERMISSION_WRITE
            )
        )
        try {
            svc.addCharacteristic(BluetoothGattCharacteristic(BleRemote.uuid,
                BluetoothGattCharacteristic.PROPERTY_READ or BluetoothGattCharacteristic.PROPERTY_WRITE,
                BluetoothGattCharacteristic.PERMISSION_READ or BluetoothGattCharacteristic.PERMISSION_WRITE))
            server.addService(svc)
        } catch (e: SecurityException) {
            Log.e(TAG, "addService 缺少权限: ${e.message}")
            lastError = "缺少蓝牙权限"
            stopBle()
            notifyStateChanged()
        } catch (e: Exception) {
            Log.e(TAG, "addService 异常: ${e.javaClass.simpleName}: ${e.message}")
            lastError = "添加 GATT 服务失败"
            stopBle()
            notifyStateChanged()
        }
    }

    private fun startAdvertising() {
        if (destroyed || !isRunning || gatt == null) return
        val adapter = bluetoothAdapter()
        if (adapter == null) {
            setAdvertising(false)
            lastError = "设备无蓝牙适配器"
            updateNotification("设备不支持蓝牙")
            notifyStateChanged()
            return
        }
        val enabled = isBluetoothEnabled(adapter) ?: run {
            setAdvertising(false)
            return
        }
        if (!enabled) {
            setAdvertising(false)
            lastError = "蓝牙未开启"
            updateNotification("蓝牙未开启，等待开启后自动广播")
            notifyStateChanged()
            return
        }
        val adv = try {
            adapter.bluetoothLeAdvertiser
        } catch (e: SecurityException) {
            setAdvertising(false)
            lastError = "缺少蓝牙广播权限"
            updateNotification("缺少蓝牙广播权限")
            Log.e(TAG, "获取 bluetoothLeAdvertiser 缺少权限: ${e.message}")
            notifyStateChanged()
            return
        } catch (e: Exception) {
            setAdvertising(false)
            lastError = "BLE 广播器不可用: ${e.javaClass.simpleName}"
            updateNotification("BLE 广播不可用")
            Log.e(TAG, "获取 bluetoothLeAdvertiser 异常: ${e.javaClass.simpleName}: ${e.message}")
            notifyStateChanged()
            return
        }
        if (adv == null) {
            setAdvertising(false)
            lastError = "当前设备不支持 BLE 广播"
            updateNotification("设备不支持 BLE 广播")
            Log.e(TAG, "bluetoothLeAdvertiser 为 null")
            notifyStateChanged()
            return
        }
        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(true)
            .setTimeout(0)
            .build()
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(BtpProtocol.SERVICE_UUID))
            .build()
        try {
            adv.startAdvertising(settings, data, advCallback)
        } catch (e: SecurityException) {
            setAdvertising(false)
            lastError = "缺少蓝牙广播权限"
            updateNotification("缺少蓝牙广播权限")
            Log.e(TAG, "startAdvertising 缺少权限: ${e.message}")
            notifyStateChanged()
        } catch (e: Exception) {
            setAdvertising(false)
            lastError = "启动广播异常: ${e.javaClass.simpleName}"
            updateNotification("BLE 广播启动失败")
            Log.e(TAG, "startAdvertising 异常: ${e.javaClass.simpleName}: ${e.message}")
            notifyStateChanged()
        }
    }

    private fun stopAdvertisingSafe() {
        try {
            val adapter = bluetoothAdapter() ?: return
            if (adapter.isEnabled) {
                adapter.bluetoothLeAdvertiser?.stopAdvertising(advCallback)
            }
        } catch (e: SecurityException) {
            Log.w(TAG, "stopAdvertising 缺少权限: ${e.message}")
        } catch (e: Exception) {
            Log.w(TAG, "stopAdvertising 异常: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun stopBle() {
        advRetryRunnable?.let { mainHandler.removeCallbacks(it) }
        advRetryRunnable = null
        advRetryAttempt = 0
        // 即使 advertising 尚为 false（仍在启动途中），也主动调用 stopAdvertising 防止僵尸广播
        stopAdvertisingSafe()
        setAdvertising(false)
        subscribed.clear()
        authenticatedBleDevices.clear()
        deviceMtu.clear()
        preparedWrites.clear()
        preparedWriteUuids.clear()
        val oldGatt = gatt
        gatt = null
        try {
            oldGatt?.close()
        } catch (e: Exception) {
            Log.w(TAG, "关闭 GATT 异常: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun setAdvertising(value: Boolean) {
        advertising = value
        isAdvertising = value
    }

    private fun safeSendResponse(
        device: BluetoothDevice,
        requestId: Int,
        status: Int,
        offset: Int,
        value: ByteArray?,
    ) {
        try {
            gatt?.sendResponse(device, requestId, status, offset, value)
        } catch (e: SecurityException) {
            Log.e(TAG, "sendResponse 缺少权限: ${e.message}")
        } catch (e: Exception) {
            Log.w(TAG, "sendResponse 异常: ${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private val advCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(s: AdvertiseSettings) {
            if (destroyed || !isRunning || gatt == null) {
                stopAdvertisingSafe()
                setAdvertising(false)
                return
            }
            advRetryAttempt = 0
            setAdvertising(true)
            lastError = null
            Log.i(TAG, "广播已开始")
            updateNotification("正在广播，电脑可通过蓝牙确认手机在附近")
            notifyStateChanged()
        }

        override fun onStartFailure(code: Int) {
            if (code == AdvertiseCallback.ADVERTISE_FAILED_ALREADY_STARTED) {
                // 同一回调已在广播中（例如蓝牙栈重复回调），视为成功
                if (!destroyed && isRunning && gatt != null) setAdvertising(true)
                return
            }
            setAdvertising(false)
            if (destroyed || !isRunning) return
            lastError = "广播失败 (code=$code)"
            Log.e(TAG, "广播失败 code=$code")
            updateNotification("广播失败 (code=$code)，稍后自动重试")
            notifyStateChanged()
            scheduleAdvertiseRetry(code)
        }
    }

    /**
     * TOO_MANY_ADVERTISERS / INTERNAL_ERROR 等广播失败通常是暂时的（其它 App 占用广播槽、蓝牙栈繁忙），
     * 原实现失败一次就永久停止广播，直到用户重开蓝牙或重启服务。这里按退避间隔自动重试。
     */
    private fun scheduleAdvertiseRetry(code: Int) {
        if (code == AdvertiseCallback.ADVERTISE_FAILED_FEATURE_UNSUPPORTED || code == AdvertiseCallback.ADVERTISE_FAILED_DATA_TOO_LARGE) return
        advRetryRunnable?.let { mainHandler.removeCallbacks(it) }
        val delay = advertiseRetryDelayMs(advRetryAttempt)
        advRetryAttempt++
        val r = Runnable {
            advRetryRunnable = null
            if (!destroyed && isRunning && gatt != null && !advertising) {
                Log.i(TAG, "重试 BLE 广播（第 $advRetryAttempt 次）")
                stopAdvertisingSafe()
                startAdvertising()
            }
        }
        advRetryRunnable = r
        mainHandler.postDelayed(r, delay)
    }

    private val callback = object : BluetoothGattServerCallback() {
        override fun onServiceAdded(status: Int, service: BluetoothGattService) {
            if (destroyed || !isRunning || gatt == null) return
            if (status == BluetoothGatt.GATT_SUCCESS) {
                startAdvertising()
            } else {
                lastError = "GATT 服务注册失败 (status=$status)"
                Log.e(TAG, "onServiceAdded 失败 status=$status")
                updateNotification("GATT 服务注册失败 (status=$status)")
                notifyStateChanged()
            }
        }

        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            if (newState != BluetoothProfile.STATE_CONNECTED) {
                subscribed.remove(device.address)
                authenticatedBleDevices.remove(device.address)
                deviceMtu.remove(device.address)
                preparedWrites.remove(device.address)
                preparedWriteUuids.remove(device.address)
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            deviceMtu[device.address] = mtu
            Log.d(TAG, "BLE MTU 已协商: $mtu")
        }

        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic,
        ) {
            when (characteristic.uuid) {
                BleRemote.uuid -> {
                    val bytes = runCatching { BleRemote.read(device.address, offset) }.getOrNull()
                    safeSendResponse(device, requestId, if (bytes != null) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE, offset, bytes)
                }
                BtpProtocol.RESPONSE_UUID -> {
                    if (offset == 0) {
                        safeSendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, ByteArray(0))
                    } else {
                        safeSendResponse(device, requestId, BluetoothGatt.GATT_INVALID_OFFSET, offset, null)
                    }
                }
                BtpProtocol.IP_SYNC_UUID -> {
                    if (offset != 0) {
                        safeSendResponse(device, requestId, BluetoothGatt.GATT_INVALID_OFFSET, offset, null)
                        return
                    }
                    val wlanIp = KeyVault.findLocalWlanIpv4()
                    val payload = if (wlanIp != null) {
                        KeyVault.buildPhoneIpSync(this@ProximityService, wlanIp) ?: ByteArray(0)
                    } else {
                        ByteArray(0)
                    }
                    safeSendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, payload)
                }
                else -> {
                    safeSendResponse(device, requestId, BluetoothGatt.GATT_READ_NOT_PERMITTED, offset, null)
                }
            }
        }

        override fun onDescriptorReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            descriptor: BluetoothGattDescriptor,
        ) {
            if (descriptor.uuid == BtpProtocol.CCCD_UUID &&
                descriptor.characteristic?.uuid == BtpProtocol.RESPONSE_UUID
            ) {
                if (offset != 0) {
                    safeSendResponse(device, requestId, BluetoothGatt.GATT_INVALID_OFFSET, offset, null)
                    return
                }
                val value = if (device.address in subscribed) {
                    BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                } else {
                    BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE
                }
                safeSendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, value)
            } else {
                safeSendResponse(device, requestId, BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, offset, null)
            }
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            d: BluetoothGattDescriptor,
            prepared: Boolean,
            needsResponse: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            val data = value ?: ByteArray(0)
            val status = if (d.uuid != BtpProtocol.CCCD_UUID || d.characteristic?.uuid != BtpProtocol.RESPONSE_UUID) {
                BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED
            } else if (prepared || offset != 0) {
                BluetoothGatt.GATT_INVALID_OFFSET
            } else if (data.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)) {
                subscribed.add(device.address)
                BluetoothGatt.GATT_SUCCESS
            } else if (data.contentEquals(BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)) {
                subscribed.remove(device.address)
                BluetoothGatt.GATT_SUCCESS
            } else {
                BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH
            }
            if (needsResponse) {
                safeSendResponse(
                    device,
                    requestId,
                    status,
                    offset,
                    if (status == BluetoothGatt.GATT_SUCCESS) data else null
                )
            }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            c: BluetoothGattCharacteristic,
            prepared: Boolean,
            needsResponse: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            val data = value ?: ByteArray(0)
            if (c.uuid == BleRemote.uuid) {
                val ok = needsResponse && !prepared && offset == 0 &&
                    runCatching { BleRemote.write(device.address, data) }.getOrDefault(false)
                if (needsResponse) safeSendResponse(device, requestId, if (ok) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE, 0, null)
                return
            }
            if (c.uuid != BtpProtocol.CHALLENGE_UUID && c.uuid != BtpProtocol.IP_SYNC_UUID) {
                if (needsResponse) {
                    safeSendResponse(device, requestId, BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, offset, null)
                }
                return
            }
            if (prepared) {
                val status = appendPreparedWrite(device.address, c.uuid, offset, data)
                if (status != BluetoothGatt.GATT_SUCCESS && c.uuid == BtpProtocol.CHALLENGE_UUID)
                    recordChallenge("失败（分段写入异常 $status）")
                if (needsResponse) {
                    safeSendResponse(
                        device,
                        requestId,
                        status,
                        offset,
                        if (status == BluetoothGatt.GATT_SUCCESS) data else null
                    )
                }
                return
            }
            if (offset != 0) {
                if (c.uuid == BtpProtocol.CHALLENGE_UUID) recordChallenge("失败（挑战偏移无效）")
                if (needsResponse) {
                    safeSendResponse(device, requestId, BluetoothGatt.GATT_INVALID_OFFSET, offset, null)
                }
                return
            }
            val ok = if (c.uuid == BtpProtocol.IP_SYNC_UUID) {
                handleIpSyncWrite(device.address, data)
            } else {
                handleChallenge(device, data)
            }
            if (needsResponse) {
                safeSendResponse(
                    device,
                    requestId,
                    if (ok) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE,
                    offset,
                    if (ok) data else null
                )
            }
        }

        override fun onExecuteWrite(device: BluetoothDevice, requestId: Int, execute: Boolean) {
            val buf = preparedWrites.remove(device.address)
            val charUuid = preparedWriteUuids.remove(device.address)
            val status = if (!execute) {
                BluetoothGatt.GATT_SUCCESS
            } else if (buf == null) {
                BluetoothGatt.GATT_FAILURE
            } else {
                val ok = if (charUuid == BtpProtocol.IP_SYNC_UUID) {
                    handleIpSyncWrite(device.address, buf.toByteArray())
                } else {
                    handleChallenge(device, buf.toByteArray())
                }
                if (ok) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE
            }
            safeSendResponse(device, requestId, status, 0, null)
        }
    }

    private fun hasConfirmedLockReceipt(): Boolean = confirmedLockReceipt?.let {
        KeyVault.isBindingCurrent(applicationContext, it)
    } == true

    private fun formatPcNotificationText(bleConnected: Boolean): String {
        val confirmed = hasConfirmedLockReceipt()
        val state = if (confirmed) BtpProtocol.PC_STATE_LOCKED else lastKnownPcLockState
        val activeName = KeyVault.activePcDisplayName(applicationContext)
        val boundPcs = KeyVault.listSavedPcs(applicationContext).filter { !it.unboundByPc }
        val multiPc = boundPcs.size > 1
        val bleSuffix = if (bleConnected) " · BLE 已连接" else ""
        if (multiPc) {
            val activeB64 = KeyVault.pcId(applicationContext)?.let {
                android.util.Base64.encodeToString(it, android.util.Base64.NO_WRAP)
            }
            val perPcParts = boundPcs.mapNotNull { pc ->
                val locked = pcLockStates[pc.pcIdB64]?.locked
                    ?: if (pc.pcIdB64 == activeB64 && state != BtpProtocol.PC_STATE_UNKNOWN) {
                        state == BtpProtocol.PC_STATE_LOCKED
                    } else null
                if (locked != null) "${pc.name}：${if (locked) "已锁定" else "已解锁"}" else null
            }
            if (perPcParts.isNotEmpty()) {
                return perPcParts.joinToString(" · ") + bleSuffix
            }
            val unlocked = lastUnlockedPcName ?: if (state == BtpProtocol.PC_STATE_UNLOCKED) activeName else null
            val locked = lastLockedPcName ?: if (state == BtpProtocol.PC_STATE_LOCKED) activeName else null
            if (unlocked != null || locked != null) {
                return "上台解锁：${unlocked ?: "—"} · 上台锁定：${locked ?: "—"}$bleSuffix"
            }
            return (if (bleConnected) "已连接 $activeName · 等待同步状态" else "正在广播，电脑可通过蓝牙确认手机在附近") + bleSuffix
        }
        return when (state) {
            BtpProtocol.PC_STATE_UNLOCKED -> "$activeName 已解锁$bleSuffix"
            BtpProtocol.PC_STATE_LOCKED -> if (confirmed) "电脑已锁屏" else "$activeName 已锁定$bleSuffix"
            else -> if (bleConnected) "已连接 $activeName · 等待同步电脑状态" else "正在广播，电脑可通过蓝牙确认手机在附近"
        }
    }

    internal fun refreshPcNotification() {
        val bleRecent = lastPcSyncMs > 0L && (System.currentTimeMillis() - lastPcSyncMs) <= 25_000L
        updateNotification(formatPcNotificationText(bleConnected = bleRecent))
    }

    private fun maybePollPcLockStaleness() {
        val now = System.currentTimeMillis()
        if (now - lastPcSyncMs <= 25_000L || now - lastStalenessPollMs < 25_000L) return
        lastStalenessPollMs = now

        val pollHost = KeyVault.resolvePcIp(this) ?: KeyVault.discoverPcIpThrottled(applicationContext)
        if (pollHost.isNullOrBlank()) {
            if (hasConfirmedLockReceipt() || lastKnownPcLockState == BtpProtocol.PC_STATE_LOCKED) refreshPcNotification()
            else if (KeyVault.listSavedPcs(applicationContext).any { !it.unboundByPc && pcLockStates.containsKey(it.pcIdB64) }) refreshPcNotification()
            else updateNotification("未检测到电脑")
            return
        }
        val snap = try {
            PcControlClient.execute(applicationContext, pollHost, RemoteCommand.STATUS, allowBle = false)
        } catch (_: Exception) {
            null
        }
        if (snap != null && snap.ok) {
            updatePcLockState(snap.locked)
        } else {
            if (hasConfirmedLockReceipt() || lastKnownPcLockState == BtpProtocol.PC_STATE_LOCKED) refreshPcNotification()
            else if (KeyVault.listSavedPcs(applicationContext).any { !it.unboundByPc && pcLockStates.containsKey(it.pcIdB64) }) refreshPcNotification()
            else updateNotification("未检测到电脑")
        }
    }

    private fun handleIpSyncWrite(deviceAddress: String, data: ByteArray): Boolean {
        val unbind = BtpProtocol.parseUnbindNotice(data)
        if (unbind != null) {
            val (revokedPcId, remoteName) = unbind
            val matchedName = KeyVault.handleRemoteUnbindNotice(applicationContext, revokedPcId, remoteName)
            if (matchedName != null) {
                val key = android.util.Base64.encodeToString(revokedPcId, android.util.Base64.NO_WRAP)
                val now = System.currentTimeMillis()
                val prev = lastUnbindNotifyByPc[key] ?: 0L
                if (now - prev >= 10 * 60_000L) {
                    lastUnbindNotifyByPc[key] = now
                    showPcUnboundNotification(matchedName)
                }
                Log.w(TAG, "收到电脑「$matchedName」解绑通知，已标记并提醒用户重新配对")
                recordError("电脑「$matchedName」已解除绑定，请重新扫码配对")
            }
            return true
        }
        if (data.size == BtpProtocol.PC_STATE_LEN &&
            data.copyOfRange(0, BtpProtocol.PC_STATE_LABEL.size).contentEquals(BtpProtocol.PC_STATE_LABEL)
        ) {
            val verified = KeyVault.verifyPcStateSync(this, data) ?: return false
            val state = verified.state
            authenticatedBleDevices.add(deviceAddress)
            Log.i(TAG, "已通过 BLE GATT 同步电脑锁屏状态: ${formatPcLockStateLabel(state)}")
            updatePcLockState(
                locked = when (state) {
                    BtpProtocol.PC_STATE_LOCKED -> true
                    BtpProtocol.PC_STATE_UNLOCKED -> false
                    else -> null
                },
                detail = "BLE 状态同步",
                pcIdB64 = verified.pcIdB64,
            )
            return true
        }
        val pcIp = KeyVault.verifyPcIpSync(this, data) ?: return false
        authenticatedBleDevices.add(deviceAddress)
        lastPcSyncMs = System.currentTimeMillis()
        KeyVault.recordAuthenticatedPcIp(applicationContext, pcIp)
        Log.i(TAG, "已通过 BLE GATT 双向认证同步电脑 IP: $pcIp")
        updateNotification(formatPcNotificationText(bleConnected = true))
        notifyStateChanged()
        return true
    }

    private fun appendPreparedWrite(address: String, uuid: java.util.UUID, offset: Int, data: ByteArray): Int {
        if (offset < 0 || offset + data.size > MAX_PREPARED_WRITE_BYTES) {
            preparedWrites.remove(address)
            preparedWriteUuids.remove(address)
            return BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH
        }
        val buf = if (offset == 0) {
            preparedWriteUuids[address] = uuid
            ByteArrayOutputStream(data.size).also { preparedWrites[address] = it }
        } else {
            preparedWrites[address] ?: return BluetoothGatt.GATT_INVALID_OFFSET
        }
        synchronized(buf) {
            if (preparedWriteUuids[address] != uuid || offset != buf.size()) {
                preparedWrites.remove(address)
                preparedWriteUuids.remove(address)
                return BluetoothGatt.GATT_INVALID_OFFSET
            }
            buf.write(data)
        }
        return BluetoothGatt.GATT_SUCCESS
    }

    private fun recordChallenge(result: String, tcp: Boolean = false) {
        challengeHistory.record(result, tcp)
        notifyStateChanged()
    }

    private sealed class SignedResponse {
        class Ok(val bytes: ByteArray, val isV2: Boolean) : SignedResponse()
        class Declined(val reason: String) : SignedResponse()
    }

    /** 根据挑战版本号自动分发 v1 (HMAC-SHA256) 或 v2 (ECDSA P-256) 应答。 */
    private fun signChallengeByVersion(challenge: ByteArray, unlocked: Boolean, remoteIp: String? = null): SignedResponse {
        if (challenge.size != BtpProtocol.CHALLENGE_LEN) {
            return SignedResponse.Declined("失败(挑战格式无效)")
        }
        return when (challenge[0]) {
            BtpProtocol.VERSION -> {
                when (val r = KeyVault.respondV1ForIp(this, remoteIp, challenge, unlocked)) {
                    is KeyVault.V1RespondResult.Success -> SignedResponse.Ok(r.response, isV2 = false)
                    KeyVault.V1RespondResult.NotPaired -> SignedResponse.Declined("失败(未配对)")
                    KeyVault.V1RespondResult.InvalidChallenge -> SignedResponse.Declined("失败(挑战格式无效)")
                    is KeyVault.V1RespondResult.Error -> SignedResponse.Declined("失败(密钥异常: ${r.reason})")
                }
            }
            EcdsaKeyVault.VERSION -> {
                val pcId = KeyVault.pcId(this) ?: return SignedResponse.Declined("失败(未配对)")
                if (!EcdsaKeyVault.hasKey()) {
                    return SignedResponse.Declined("失败(未生成v2密钥)")
                }
                val resp = EcdsaKeyVault.signChallenge(pcId, challenge, unlocked)
                    ?: return SignedResponse.Declined("失败(v2签名失败)")
                SignedResponse.Ok(resp, isV2 = true)
            }
            else -> SignedResponse.Declined("失败(挑战格式无效)")
        }
    }

    /** 返回 true 表示已发出应答。手机锁定且设置了"仅解锁时响应"则不应答。 */
    private fun handleChallenge(device: BluetoothDevice, challenge: ByteArray): Boolean {
        return try {
            val km = getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            val unlocked = km != null && !km.isDeviceLocked
            if (requireUnlocked && !unlocked) {
                recordChallenge("已拒绝(手机锁定)")
                return false
            }
            val signed = when (val r = signChallengeByVersion(challenge, unlocked)) {
                is SignedResponse.Ok -> r
                is SignedResponse.Declined -> {
                    recordChallenge(r.reason)
                    return false
                }
            }
            val resp = signed.bytes
            if (device.address !in subscribed) {
                recordChallenge("失败(未订阅通知)")
                return false
            }
            val server = gatt
            val ch = server?.getService(BtpProtocol.SERVICE_UUID)?.getCharacteristic(BtpProtocol.RESPONSE_UUID)
            if (server == null || ch == null) {
                recordChallenge("失败(找不到响应特征)")
                return false
            }
            val mtu = deviceMtu[device.address]
            if (mtu != null && mtu < resp.size + 3) {
                Log.w(TAG, "当前 MTU=$mtu 小于应答所需 ${resp.size + 3} 字节，通知可能被截断")
            }
            val sent = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    server.notifyCharacteristicChanged(device, ch, false, resp) == BluetoothStatusCodes.SUCCESS
                } else {
                    synchronized(notifyLock) {
                        @Suppress("DEPRECATION")
                        ch.value = resp
                        @Suppress("DEPRECATION")
                        server.notifyCharacteristicChanged(device, ch, false)
                    }
                }
            } catch (e: SecurityException) {
                Log.e(TAG, "notifyCharacteristicChanged 缺少权限: ${e.message}")
                false
            } catch (e: Exception) {
                Log.e(TAG, "notifyCharacteristicChanged 异常: ${e.javaClass.simpleName}: ${e.message}")
                false
            }
            if (sent) {
                val state = if (unlocked) "已解锁" else "锁定"
                val tag = if (signed.isV2) "v2 " else ""
                recordChallenge("已应答 ${tag}($state)")
                // 仅在当前 BLE 对端已通过 HMAC 双向认证（确认为已配对电脑）时，才将通知栏更新为「已连接电脑」
                if (device.address in authenticatedBleDevices) {
                    lastPcSyncMs = System.currentTimeMillis()
                    updateNotification(formatPcNotificationText(bleConnected = true))
                }
            } else {
                recordChallenge("失败(通知发送失败)")
            }
            sent
        } catch (e: Exception) {
            Log.e(TAG, "handleChallenge 异常: ${e.javaClass.simpleName}: ${e.message}")
            recordChallenge("失败(${e.javaClass.simpleName})")
            false
        }
    }

    private val checkP2p = Runnable { syncP2p() }

    private fun syncP2p() {
        mainHandler.removeCallbacks(checkP2p)
        if (!destroyed && p2pEnabled && KeyVault.isPaired(this)) {
            if (p2pServer?.accepting != true) {
                stopP2p()
                startP2p()
            }
            mainHandler.postDelayed(checkP2p, 10000L)
        } else {
            stopP2p()
        }
    }

    private fun startP2p() {
        if (destroyed) return
        if (lastPeerIp == null) {
            lastPeerIp = lastPcIp
        }
        val server = P2pChallengeServer(
            port = P2pChallengeServer.DEFAULT_PORT,
            responder = { req -> handleTcpChallenge(req, null) },
            onStatus = { listening, err ->
                isP2pListening = listening
                if (!listening && err != null) {
                    Log.w(TAG, "P2P TCP 监听未启动: $err")
                } else if (listening && err != null) {
                    Log.w(TAG, err)
                    recordError(err)
                } else if (listening) {
                    Log.i(TAG, "P2P TCP/UDP 挑战与发现服务已监听端口 ${P2pChallengeServer.DEFAULT_PORT}")
                }
                notifyStateChanged()
            },
            discoveryResponder = { pcId, nonce, tsBytes, pcMac -> handleDiscovery(pcId, nonce, tsBytes, pcMac, null) },
            onPeerAuthenticated = { ip ->
                KeyVault.recordAuthenticatedPcIp(applicationContext, ip)
                notifyStateChanged()
            },
            responderWithPeer = { req, ip -> handleTcpChallenge(req, ip) },
            discoveryResponderWithPeer = { pcId, nonce, tsBytes, pcMac, ip -> handleDiscovery(pcId, nonce, tsBytes, pcMac, ip) },
        )
        if (server.start()) {
            p2pServer = server
        } else {
            server.stop()
        }
    }

    private fun handleDiscovery(
        reqPcId: ByteArray,
        nonce: ByteArray,
        tsBytes: ByteArray,
        pcMac: ByteArray,
        remoteIp: String? = null,
    ): ByteArray? {
        return try {
            KeyVault.respondDiscovery(this, reqPcId, nonce, tsBytes, pcMac, P2pChallengeServer.DEFAULT_PORT, remoteIp)
        } catch (e: Exception) {
            Log.e(TAG, "handleDiscovery 异常: ${e.javaClass.simpleName}: ${e.message}")
            null
        }
    }

    private fun stopP2p() {
        mainHandler.removeCallbacks(checkP2p)
        val old = p2pServer
        p2pServer = null
        old?.stop()
        isP2pListening = false
    }

    private fun handleTcpChallenge(challenge: ByteArray, remoteIp: String? = null): ByteArray? {
        return try {
            val km = getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
            val unlocked = km != null && !km.isDeviceLocked
            if (requireUnlocked && !unlocked) {
                recordChallenge("已拒绝（要求手机解锁）", tcp = true)
                return null
            }
            when (val r = signChallengeByVersion(challenge, unlocked, remoteIp)) {
                is SignedResponse.Ok -> {
                    val state = if (unlocked) "已解锁" else "锁定"
                    val tag = if (r.isV2) "v2 " else ""
                    recordChallenge("已应答 ${tag}($state)", tcp = true)
                    r.bytes
                }
                is SignedResponse.Declined -> {
                    recordChallenge(r.reason, tcp = true)
                    null
                }
            }
        } catch (e: Exception) {
            recordChallenge("应答失败（${e.javaClass.simpleName}）", tcp = true)
            Log.e(TAG, "handleTcpChallenge 异常: ${e.javaClass.simpleName}: ${e.message}")
            null
        }
    }

    override fun onDestroy() {
        if (activeInstance === this) activeInstance = null
        destroyed = true
        foregroundStarted = false
        isRunning = false
        SynoShareManager.stop()
        cancelPendingStart()
        unregisterBtStateReceiver()
        unregisterBatteryReceiver()
        unregisterClipboardObserver()
        unregisterPhoneStateObserver()
        unregisterScreenshotObserver()
        RootMirrorClient.removeStateListener(mirrorStateListener)
        stopClipboardSyncLoop()
        stopFindPhoneRingInternal(notify = false)
        batteryExecutor.shutdownNow()
        stopBle()
        stopP2p()
        notifyStateChanged()
        super.onDestroy()
    }

    companion object {
        const val TAG = "BtProximity"
        const val CHANNEL = "btp"
        private const val BATTERY_CHANNEL = "btp_battery"
        private const val RING_CHANNEL = "btp_ring"
        private const val NOTIFICATION_ID = 1
        private const val BATTERY_NOTIFICATION_ID = 2
        private const val RING_NOTIFICATION_ID = 3
        private const val INBOX_CHANNEL = "btp_inbox"
        private const val INBOX_NOTIFICATION_BASE = 1000
        private const val MAX_PREPARED_WRITE_BYTES = 128
        const val ACTION_STOP = "com.btproximity.STOP"
        const val ACTION_STOP_RING = "com.btproximity.STOP_RING"
        const val ACTION_SYNC_P2P = "com.btproximity.SYNC_P2P"
        const val ACTION_SYNC_BATTERY_GUARD = "com.btproximity.SYNC_BATTERY_GUARD"
        const val ACTION_SYNC_CLIPBOARD = "com.btproximity.SYNC_CLIPBOARD"
        const val ACTION_RETRY_EXHAUSTED_ACKS = "com.btproximity.RETRY_EXHAUSTED_ACKS"
        const val EXTRA_CLIPBOARD_TEXT = "clip_text"
        const val ACTION_OPEN_DOWNLOADS_DIR = "com.btproximity.OPEN_DOWNLOADS_DIR"
        const val EXTRA_SAVED_FILE_NAME = "saved_file_name"

        /** 剪贴板 / 收件箱轮询间隔：亮屏 1.5s；熄屏 8s，避免 7x24 小时每 1.5s 两次 TCP+Keystore 握手耗电。 */
        internal fun clipboardPollIntervalMs(screenInteractive: Boolean): Long =
            if (screenInteractive) 1_500L else 8_000L

        /** BLE 广播失败后的退避重试间隔：2s、5s、15s、30s，之后每 60s。 */
        internal fun advertiseRetryDelayMs(attempt: Int): Long = when {
            attempt <= 0 -> 2_000L
            attempt == 1 -> 5_000L
            attempt == 2 -> 15_000L
            attempt == 3 -> 30_000L
            else -> 60_000L
        }

        /** MainActivity 可见时为 true（由 Activity onResume/onPause 维护），用于决定能否直接拉起界面。 */
        @Volatile
        var isAppInForeground: Boolean = false

        fun hasRequiredBtPermissions(context: Context): Boolean {
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_ADVERTISE) == PackageManager.PERMISSION_GRANTED &&
                    ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED
            } else {
                ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH) == PackageManager.PERMISSION_GRANTED &&
                    ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_ADMIN) == PackageManager.PERMISSION_GRANTED
            }
        }

        @Volatile
        var isRunning: Boolean = false
            private set

        @Volatile
        var isAdvertising: Boolean = false
            private set

        @Volatile
        var isP2pListening: Boolean = false
            private set

        @Volatile
        var isRinging: Boolean = false
            private set

        @Volatile
        var lastPeerIp: String? = null
            private set

        internal fun updateLastPeerIp(ip: String?) {
            lastPeerIp = ip?.trim()?.takeIf { it.isNotEmpty() }
            notifyStateChanged()
        }

        @Volatile
        var exhaustedFileAckCount: Int = 0
            private set

        @Volatile
        var lastError: String? = null
            private set

        @Volatile
        var currentBatteryPercent: Int? = null
            private set

        @Volatile
        var lowBatteryLockPaused: Boolean = false
            private set

        @Volatile
        var lastClipboardStatus: String? = null
            private set

        @Volatile
        var lastClipboardPreview: String? = null
            private set

        internal val challengeHistory = ChallengeHistory()

        @Volatile
        var lastKnownPcLockState: Byte = BtpProtocol.PC_STATE_UNKNOWN
            private set

        @Volatile
        var lastUnlockedPcName: String? = null
            private set

        @Volatile
        var lastLockedPcName: String? = null
            private set

        data class LockLogEntry(
            val timeMs: Long,
            val pcName: String,
            val locked: Boolean,
            val detail: String,
        )

        private const val LOCK_LOG_PREFS = "lock_history"
        private const val KEY_LOCK_LOGS = "entries_json"
        private const val KEY_LAST_UNLOCKED = "last_unlocked_pc"
        private const val KEY_LAST_LOCKED = "last_locked_pc"
        private val lockLogLock = Any()

        fun getLockLogs(ctx: Context): List<LockLogEntry> {
            synchronized(lockLogLock) {
                val prefs = ctx.applicationContext.getSharedPreferences(LOCK_LOG_PREFS, 0)
                if (lastUnlockedPcName == null) lastUnlockedPcName = prefs.getString(KEY_LAST_UNLOCKED, null)
                if (lastLockedPcName == null) lastLockedPcName = prefs.getString(KEY_LAST_LOCKED, null)
                val raw = prefs.getString(KEY_LOCK_LOGS, null) ?: return emptyList()
                return runCatching {
                    val arr = org.json.JSONArray(raw)
                    (0 until arr.length()).mapNotNull { i ->
                        val o = arr.optJSONObject(i) ?: return@mapNotNull null
                        LockLogEntry(
                            timeMs = o.optLong("t"),
                            pcName = o.optString("n").ifBlank { "电脑" },
                            locked = o.optBoolean("l"),
                            detail = o.optString("d"),
                        )
                    }
                }.getOrDefault(emptyList())
            }
        }

        fun clearLockLogs(ctx: Context) {
            synchronized(lockLogLock) {
                ctx.applicationContext.getSharedPreferences(LOCK_LOG_PREFS, 0).edit()
                    .remove(KEY_LOCK_LOGS)
                    .apply()
            }
        }

        private fun appendLockLog(ctx: Context, pcName: String, locked: Boolean, detail: String) {
            synchronized(lockLogLock) {
                val appCtx = ctx.applicationContext
                val now = System.currentTimeMillis()
                val existing = getLockLogs(appCtx)
                val head = existing.firstOrNull()
                if (head != null && head.pcName == pcName && head.locked == locked && (now - head.timeMs) < 3000L) {
                    return
                }
                val updated = (listOf(LockLogEntry(now, pcName, locked, detail)) + existing).take(100)
                val arr = org.json.JSONArray()
                updated.forEach { e ->
                    arr.put(
                        org.json.JSONObject()
                            .put("t", e.timeMs)
                            .put("n", e.pcName)
                            .put("l", e.locked)
                            .put("d", e.detail)
                    )
                }
                val ed = appCtx.getSharedPreferences(LOCK_LOG_PREFS, 0).edit()
                    .putString(KEY_LOCK_LOGS, arr.toString())
                if (locked) {
                    lastLockedPcName = pcName
                    ed.putString(KEY_LAST_LOCKED, pcName)
                } else {
                    lastUnlockedPcName = pcName
                    ed.putString(KEY_LAST_UNLOCKED, pcName)
                }
                ed.apply()
            }
        }

        @Volatile
        var lastPcSyncMs: Long = 0L
            private set

        @Volatile
        private var activeInstance: ProximityService? = null

        fun formatPcLockStateLabel(state: Byte): String = when (state) {
            BtpProtocol.PC_STATE_UNLOCKED -> "电脑已解锁"
            BtpProtocol.PC_STATE_LOCKED -> "电脑已锁屏"
            else -> "电脑状态未知"
        }

        internal data class PcLockEntry(
            val pcIdB64: String,
            val pcName: String,
            val locked: Boolean,
            val updatedAtMs: Long,
        )

        private val pcLockStates = java.util.concurrent.ConcurrentHashMap<String, PcLockEntry>()

        internal fun updatePcLockState(
            locked: Boolean?,
            pcName: String? = null,
            detail: String? = null,
            pcIdB64: String? = null,
        ) {
            val service = activeInstance
            val activeId = service?.applicationContext?.let { ctx -> KeyVault.pcId(ctx)?.let {
                android.util.Base64.encodeToString(it, android.util.Base64.NO_WRAP)
            } }
            val isActive = pcIdB64.isNullOrBlank() || pcIdB64 == activeId
            if (locked == false && isActive) service?.confirmedLockReceipt = null
            val prev = lastKnownPcLockState
            val next = when (locked) {
                true -> BtpProtocol.PC_STATE_LOCKED
                false -> BtpProtocol.PC_STATE_UNLOCKED
                null -> BtpProtocol.PC_STATE_UNKNOWN
            }
            if (isActive) {
                lastKnownPcLockState = next
                lastPcSyncMs = System.currentTimeMillis()
            }
            val ctx = activeInstance?.applicationContext
            if (ctx != null && locked != null) {
                val targetB64 = pcIdB64?.takeIf { it.isNotBlank() } ?: KeyVault.pcId(ctx)?.let {
                    android.util.Base64.encodeToString(it, android.util.Base64.NO_WRAP)
                }
                val resolvedName = pcName?.takeIf { it.isNotBlank() }
                    ?: targetB64?.let { b64 -> KeyVault.listSavedPcs(ctx).firstOrNull { it.pcIdB64 == b64 }?.name }
                    ?: KeyVault.activePcDisplayName(ctx)
                if (!targetB64.isNullOrBlank()) {
                    pcLockStates[targetB64] = PcLockEntry(targetB64, resolvedName, locked, System.currentTimeMillis())
                }
                if (locked) lastLockedPcName = resolvedName else lastUnlockedPcName = resolvedName
                if (prev != next || detail != null) {
                    appendLockLog(ctx, resolvedName, locked, detail ?: if (locked) "电脑已锁定" else "电脑已解锁")
                }
            }
            activeInstance?.refreshPcNotification()
            notifyStateChanged()
        }

        @Volatile
        var onStateChanged: (() -> Unit)? = null

        internal fun recordError(message: String) {
            lastError = message
            notifyStateChanged()
        }

        internal fun notifyPairedPcNameChanged() = notifyStateChanged()

        private fun notifyStateChanged() {
            onStateChanged?.invoke()
        }
    }
}
