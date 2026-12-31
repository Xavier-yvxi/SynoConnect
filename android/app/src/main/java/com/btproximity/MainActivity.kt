package com.btproximity

import android.Manifest
import android.bluetooth.BluetoothManager
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.core.content.ContextCompat
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalLayoutDirection
import android.util.Log
import kotlin.math.abs
import kotlin.math.roundToInt
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.BluetoothSearching
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.btproximity.KeyVault.autoClipboardSync
import com.btproximity.KeyVault.autoStartOnBoot
import com.btproximity.KeyVault.bgClipboardAutoRelay
import com.btproximity.KeyVault.lastSeenPcClipboardSeq
import com.btproximity.KeyVault.manualPcIp
import com.btproximity.KeyVault.lowBatteryGuardEnabled
import com.btproximity.KeyVault.lowBatteryThreshold
import com.btproximity.KeyVault.notificationMirrorEnabled
import com.btproximity.KeyVault.p2pEnabled
import com.btproximity.KeyVault.requireUnlocked
import com.btproximity.KeyVault.rootSilentUpdate
import com.btproximity.KeyVault.themeMode
import com.btproximity.ui.BtProximityTheme
import com.google.zxing.client.android.Intents
import com.google.zxing.integration.android.IntentIntegrator
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

@Immutable
data class ChromeUiState(
    val themeMode: String = "light",
    val errorDialogTitle: String? = null,
    val errorDialogMsg: String? = null,
    val availableUpdate: InterconnectClient.AppUpdateCheckResult? = null,
    val showUnpairDialog: Boolean = false,
    val pendingShare: PendingSharePayload? = null,
    val showPickDeviceForFileDialog: Boolean = false,
    val paired: Boolean = false,
    val lastPcIp: String? = null,
    val savedPcs: List<KeyVault.SavedPcProfile> = emptyList(),
    val showOnboarding: Boolean = false,
    val updateBusy: Boolean = false,
    val updateStatusText: String? = null,
    val updateProgress: Float? = null,
)

@Immutable
data class HomeUiState(
    val paired: Boolean = false,
    val batteryIgnored: Boolean = false,
    val btOn: Boolean = false,
    val blePermGranted: Boolean = false,
    val serviceRunning: Boolean = false,
    val advertising: Boolean = false,
    val p2pListening: Boolean = false,
    val lastChallengeText: String = "暂无记录",
    val lastError: String? = null,
    val lastPcIp: String? = null,
    val remoteBusy: Boolean = false,
    val remoteStatusText: String? = null,
    val clipboardStatusText: String? = null,
    val clipboardPreview: String? = null,
    val ringing: Boolean = false,
    val activeSuggestedPc: KeyVault.SavedPcProfile? = null,
)

@Immutable
data class InterconnectUiState(
    val mirroringActive: Boolean = false,
    val interconnectBusy: Boolean = false,
    val interconnectProgress: Float? = null,
    val interconnectProgressText: String? = null,
    val interconnectStatusText: String? = null,
    val notificationMirrorEnabled: Boolean = false,
    val notifListenerGranted: Boolean = false,
    val notifListenerConnected: Boolean = false,
    val lastPcIp: String? = null,
    val batteryIgnored: Boolean = false,
    val notifLastStatus: String = "暂无转发记录",
    val notifTestBusy: Boolean = false,
    val savedPcs: List<KeyVault.SavedPcProfile> = emptyList(),
    val activePcIdB64: String? = null,
)

@Immutable
data class PairUiState(
    val paired: Boolean = false,
    val securityLevel: String = "未配对",
    val v2KeyExists: Boolean = false,
    val v2SecurityLevel: String = "未生成",
    val v2PublicKeyCode: String? = null,
    val v2Generating: Boolean = false,
    val savedPcs: List<KeyVault.SavedPcProfile> = emptyList(),
    val activePcIdB64: String? = null,
)

@Immutable
data class SettingsUiState(
    val themeMode: String = "light",
    val requireUnlocked: Boolean = false,
    val autoStartOnBoot: Boolean = true,
    val p2pEnabled: Boolean = false,
    val lowBatteryGuardEnabled: Boolean = false,
    val lowBatteryThreshold: Int = 20,
    val batteryPercent: Int? = null,
    val lowBatteryLockPaused: Boolean = false,
    val autoClipboardSync: Boolean = true,
    val bgClipboardAutoRelay: Boolean = false,
    val blePermGranted: Boolean = false,
    val notifyPermGranted: Boolean = true,
    val batteryIgnored: Boolean = false,
    val rootAvailable: Boolean = false,
    val rootBusy: Boolean = false,
    val rootStatusText: String? = null,
    val rootSilentUpdate: Boolean = true,
    val lastPcIp: String? = null,
    val updateBusy: Boolean = false,
    val updateStatusText: String? = null,
    val updateProgress: Float? = null,
)

@Stable
class AppUiStore {
    val chrome: MutableState<ChromeUiState> = mutableStateOf(ChromeUiState())
    val home: MutableState<HomeUiState> = mutableStateOf(HomeUiState())
    val interconnect: MutableState<InterconnectUiState> = mutableStateOf(InterconnectUiState())
    val pair: MutableState<PairUiState> = mutableStateOf(PairUiState())
    val settings: MutableState<SettingsUiState> = mutableStateOf(SettingsUiState())
}

private inline fun <T> MutableState<T>.updateIfChanged(transform: (T) -> T) {
    val cur = value
    val next = transform(cur)
    if (next != cur) value = next
}

data class PendingSharePayload(
    val uris: List<Uri> = emptyList(),
    val text: String? = null,
    val displayLabel: String = "",
)

private data class KeystoreSnapshot(
    val paired: Boolean = false,
    val securityLevel: String = "未配对",
    val v2KeyExists: Boolean = false,
    val v2SecurityLevel: String = "未生成",
    val v2PublicKeyCode: String? = null,
    val v2Generating: Boolean = false,
    val remoteBusy: Boolean = false,
    val remoteStatusText: String? = null,
    val clipboardBusy: Boolean = false,
    val clipboardStatusText: String? = null,
    val clipboardPreview: String? = null,
    val autoClipboardSync: Boolean = true,
    val interconnectBusy: Boolean = false,
    val interconnectStatusText: String? = null,
    val interconnectProgress: Float? = null,
    val interconnectProgressText: String? = null,
    val updateBusy: Boolean = false,
    val updateStatusText: String? = null,
    val updateProgress: Float? = null,
    val availableUpdate: InterconnectClient.AppUpdateCheckResult? = null,
)

private sealed class KeystoreEvent {
    class ToastMessage(val msg: String) : KeystoreEvent()
    class ErrorDialog(val title: String, val msg: String) : KeystoreEvent()
}

/**
 * 进程级单线程 Keystore 后台执行器：
 * - 将所有 Android Keystore / TEE / StrongBox Binder IPC 移出主线程，避免 UI 卡顿或 ANR；
 * - 不持有 Activity 引用，屏幕旋转或 Activity 销毁时不泄漏，并保留正在进行的 v2 生成状态与结果。
 */
private object KeystoreWorker {
    private val executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "btp-keystore-worker").apply { isDaemon = true }
    }
    // 网络操作（文件发送、P2P 更新下载、远程指令、剪贴板）单独一个线程，
    // 避免 45s 的更新下载等长任务挡住配对 / 取消配对 / 导出公钥等 Keystore 操作。
    private val netExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "btp-net-worker").apply { isDaemon = true }
    }

    /**
     * 执行器线程上的未捕获异常会直接杀死整个进程（例如磁盘满时写更新 APK 抛 IOException），
     * 并让 busy 标志永远为 true；这里统一兜底并复位所有 busy 状态。
     */
    private fun guarded(tag: String, block: () -> Unit): Runnable = Runnable {
        try {
            block()
        } catch (t: Throwable) {
            Log.e(ProximityService.TAG, "$tag 任务异常: ${t.javaClass.simpleName}: ${t.message}")
            updateSnapshot(KeystoreEvent.ToastMessage("操作失败: ${t.javaClass.simpleName}")) {
                it.copy(
                    remoteBusy = false,
                    clipboardBusy = false,
                    interconnectBusy = false,
                    updateBusy = false,
                    v2Generating = false,
                )
            }
        }
    }

    private fun runKs(block: () -> Unit) = executor.execute(guarded("keystore", block))

    private fun runNet(block: () -> Unit) = netExecutor.execute(guarded("net", block))
    private val mainHandler = Handler(Looper.getMainLooper())
    private val refreshQueued = AtomicBoolean(false)
    private val stateLock = Any()
    private val eventLock = Any()

    @Volatile
    var snapshot: KeystoreSnapshot = KeystoreSnapshot()
        private set

    @Volatile
    private var pendingEvent: KeystoreEvent? = null

    @Volatile
    private var listener: ((KeystoreSnapshot, KeystoreEvent?) -> Unit)? = null

    fun attach(cb: (KeystoreSnapshot, KeystoreEvent?) -> Unit) {
        listener = cb
        val ev = synchronized(eventLock) {
            val e = pendingEvent
            pendingEvent = null
            e
        }
        cb(snapshot, ev)
    }

    fun detach(cb: (KeystoreSnapshot, KeystoreEvent?) -> Unit) {
        if (listener === cb) {
            listener = null
        }
    }

    private fun updateSnapshot(
        event: KeystoreEvent? = null,
        transform: (KeystoreSnapshot) -> KeystoreSnapshot,
    ) {
        val updated = synchronized(stateLock) {
            val next = transform(snapshot)
            snapshot = next
            next
        }
        if (event != null) {
            synchronized(eventLock) { pendingEvent = event }
        }
        mainHandler.post {
            val cb = listener ?: return@post
            val ev = synchronized(eventLock) {
                val e = pendingEvent
                pendingEvent = null
                e
            }
            cb(updated, ev)
        }
    }

    private fun refreshKeystoreFields(
        appCtx: Context,
        v2Generating: Boolean,
        event: KeystoreEvent? = null,
        overrideV2Code: String? = null,
        useOverrideV2Code: Boolean = false,
        clearRemoteStatus: Boolean = false,
    ) {
        val paired = KeyVault.isPaired(appCtx)
        val secLevel = if (paired) KeyVault.securityLevelLabel(appCtx) else "未配对"
        val hasV2 = EcdsaKeyVault.hasKey()
        val v2Level = EcdsaKeyVault.securityLevelLabel()
        val pcId = if (paired) KeyVault.pcId(appCtx) else null
        val v2Code = if (useOverrideV2Code) {
            overrideV2Code
        } else if (paired && hasV2 && pcId != null) {
            EcdsaKeyVault.exportExistingPublicKeyCode(pcId)
        } else {
            null
        }
        updateSnapshot(event) { cur ->
            cur.copy(
                paired = paired,
                securityLevel = secLevel,
                v2KeyExists = hasV2,
                v2SecurityLevel = v2Level,
                v2PublicKeyCode = v2Code,
                v2Generating = v2Generating,
                remoteStatusText = if (!paired || clearRemoteStatus) null else cur.remoteStatusText,
            )
        }
    }

    fun refresh(context: Context) {
        val appCtx = context.applicationContext
        if (!refreshQueued.compareAndSet(false, true)) return
        runKs {
            refreshQueued.set(false)
            if (snapshot.v2Generating) {
                val paired = KeyVault.isPaired(appCtx)
                val secLevel = if (paired) KeyVault.securityLevelLabel(appCtx) else "未配对"
                updateSnapshot { cur ->
                    cur.copy(
                        paired = paired,
                        securityLevel = secLevel,
                        v2PublicKeyCode = if (paired) cur.v2PublicKeyCode else null,
                    )
                }
            } else {
                refreshKeystoreFields(appCtx, v2Generating = false)
            }
        }
    }

    fun pair(context: Context, pairing: BtpProtocol.Pairing) {
        val appCtx = context.applicationContext
        runKs {
            try {
                KeyVault.pair(appCtx, pairing)
                // 重新配对时撤销旧的 v2 硬件密钥并清除旧电脑 IP，避免沿用旧电脑绑定
                EcdsaKeyVault.deleteKey()
                ProximityService.updateLastPeerIp(null)
                refreshKeystoreFields(
                    appCtx,
                    v2Generating = false,
                    event = KeystoreEvent.ToastMessage("配对成功"),
                    clearRemoteStatus = true,
                )
            } catch (e: Exception) {
                pairing.key.fill(0)
                refreshKeystoreFields(
                    appCtx,
                    v2Generating = false,
                    event = KeystoreEvent.ErrorDialog(
                        "配对保存失败",
                        "无法将密钥写入 Android Keystore: ${e.javaClass.simpleName}"
                    ),
                )
            }
        }
    }

    fun unpair(context: Context) {
        val appCtx = context.applicationContext
        runKs {
            val target = KeyVault.pcId(appCtx) ?: return@runKs
            val targetId = android.util.Base64.encodeToString(target, android.util.Base64.NO_WRAP)
            val binding = KeyVault.captureUnbindSnapshot(appCtx, null)
            val pcNotified = binding != null && binding.pcIdB64 == targetId &&
                InterconnectClient.notifyPcBeforeUnbinding(appCtx, binding)
            synchronized(KeyVault) {
                val wasActive = target.contentEquals(KeyVault.pcId(appCtx))
                KeyVault.unbindSavedPc(appCtx, targetId)
                if (wasActive) EcdsaKeyVault.deleteKey()
            }
            if (!KeyVault.isPaired(appCtx)) {
                try { appCtx.stopService(Intent(appCtx, ProximityService::class.java)) } catch (_: Exception) {}
            }
            refreshKeystoreFields(
                appCtx,
                v2Generating = false,
                event = KeystoreEvent.ToastMessage(if (pcNotified) "已解绑，电脑已收到通知" else "已在本机解绑，电脑未确认"),
                clearRemoteStatus = true,
            )
        }
    }

    fun switchPcProfile(context: Context, profile: KeyVault.SavedPcProfile) {
        val appCtx = context.applicationContext
        runKs {
            val msg = when (KeyVault.switchToPcProfile(appCtx, profile)) {
                KeyVault.SwitchResult.OK -> {
                    // 清除上一台电脑的运行时 IP，避免继续连到旧电脑
                    ProximityService.updateLastPeerIp(null)
                    if (EcdsaKeyVault.hasKey()) {
                        "已切换到：${profile.name}（若该电脑启用了 v2 硬件密钥，请在配对页重新导出公钥）"
                    } else {
                        "已切换到：${profile.name}"
                    }
                }
                KeyVault.SwitchResult.KEY_MISSING ->
                    "无法切换到「${profile.name}」：手机上没有该电脑的配对密钥（旧版本保存的配置或已取消配对），请重新扫码配对该电脑"
            }
            refreshKeystoreFields(
                appCtx,
                v2Generating = false,
                event = KeystoreEvent.ToastMessage(msg),
                clearRemoteStatus = true,
            )
        }
    }

    fun saveCurrentPcProfile(context: Context, name: String) {
        val appCtx = context.applicationContext
        runKs {
            val ok = KeyVault.saveCurrentPcProfile(appCtx, name)
            updateSnapshot(KeystoreEvent.ToastMessage(if (ok) "已保存电脑配置" else "尚未配对电脑")) { it }
        }
    }

    fun exportV2PublicKey(context: Context) {
        val appCtx = context.applicationContext
        if (snapshot.v2Generating) return
        updateSnapshot { it.copy(v2Generating = true) }
        runKs {
            try {
                val pcId = KeyVault.pcId(appCtx)
                if (pcId == null) {
                    refreshKeystoreFields(appCtx, v2Generating = false, event = KeystoreEvent.ToastMessage("请先完成电脑配对"))
                    return@runKs
                }
                val snapshotPcId = pcId.copyOf()
                val existed = EcdsaKeyVault.hasKey()
                val code = EcdsaKeyVault.exportPublicKeyCode(snapshotPcId)
                if (!KeyVault.isPaired(appCtx)) {
                    EcdsaKeyVault.deleteKey()
                    refreshKeystoreFields(appCtx, v2Generating = false)
                    return@runKs
                }
                val curPcId = KeyVault.pcId(appCtx)
                if (curPcId == null || !curPcId.contentEquals(snapshotPcId)) {
                    refreshKeystoreFields(appCtx, v2Generating = false)
                    return@runKs
                }
                val event = if (code != null) {
                    KeystoreEvent.ToastMessage(if (existed) "已导出 v2 硬件公钥" else "已生成并导出 v2 硬件公钥")
                } else {
                    KeystoreEvent.ErrorDialog(
                        "生成硬件公钥失败",
                        "无法在 Android Keystore 中生成或导出 ECDSA P-256 公钥。"
                    )
                }
                refreshKeystoreFields(
                    appCtx,
                    v2Generating = false,
                    event = event,
                    overrideV2Code = code,
                    useOverrideV2Code = true,
                )
            } catch (e: Exception) {
                refreshKeystoreFields(
                    appCtx,
                    v2Generating = false,
                    event = KeystoreEvent.ErrorDialog(
                        "生成硬件公钥失败",
                        "${e.javaClass.simpleName}: ${e.message ?: "未知错误"}"
                    ),
                )
            }
        }
    }

    private fun activateTarget(ctx: Context, profile: KeyVault.SavedPcProfile): Boolean {
        if (KeyVault.captureBindingSnapshot(ctx)?.pcIdB64 == profile.pcIdB64) return true
        if (KeyVault.switchToPcProfile(ctx, profile) == KeyVault.SwitchResult.OK) return true
        updateSnapshot(KeystoreEvent.ToastMessage("目标电脑配对已失效，请重新配对")) {
            it.copy(interconnectBusy = false, interconnectProgress = null, interconnectStatusText = "配对已失效")
        }
        return false
    }

    private fun resolveOrDiscoverHost(appCtx: Context, preferredHost: String? = null): String? =
        DirectWifi.host(appCtx) ?: preferredHost?.trim()?.takeIf { it.isNotEmpty() }
            ?: KeyVault.resolvePcIp(appCtx)
            ?: KeyVault.discoverPcIpThrottled(appCtx)

    fun sendRemoteCommand(context: Context, command: RemoteCommand, approval: UnlockApproval? = null) {
        val appCtx = context.applicationContext
        if (snapshot.remoteBusy) return
        updateSnapshot { it.copy(remoteBusy = true) }
        runNet {
            val boundPcs = KeyVault.listSavedPcs(appCtx).filter { !it.unboundByPc }
            val activeB64 = KeyVault.pcId(appCtx)?.let { android.util.Base64.encodeToString(it, android.util.Base64.NO_WRAP) }
            val broadcastMulti = boundPcs.size > 1 && command in setOf(
                RemoteCommand.LOCK_NOW,
                RemoteCommand.UNLOCK_ONCE,
                RemoteCommand.KEEP_ALIVE_15M,
                RemoteCommand.STATUS,
            )
            if (broadcastMulti) {
                val futures = boundPcs.map { pc ->
                    java.util.concurrent.CompletableFuture.supplyAsync {
                        val isActive = pc.pcIdB64 == activeB64
                        val snap = try {
                            if (isActive) {
                                PcControlClient.execute(appCtx, KeyVault.resolvePcIp(appCtx).orEmpty(), command, approval = approval)
                            } else {
                                PcControlClient.executeForPc(appCtx, pc, command, allowBle = false, approval = approval)
                            }
                        } catch (e: Exception) {
                            RemoteStatusSnapshot.failure("${e.javaClass.simpleName}: ${e.message ?: "未知错误"}")
                        }
                        if (snap.ok) {
                            ProximityService.updatePcLockState(snap.locked, pcName = pc.name, pcIdB64 = pc.pcIdB64)
                        }
                        pc to snap
                    }
                }
                val results = futures.map { it.join() }
                val okCount = results.count { it.second.ok }
                val summary = results.joinToString(" · ") { (pc, res) ->
                    val tag = if (res.ok) (if (res.locked) "已锁定" else "已解锁") else (res.message ?: "失败")
                    "${pc.name}:$tag"
                }
                val feedback = if (okCount > 0) "已同步 $okCount/${results.size} 台电脑（$summary）" else "多台电脑指令失败（$summary）"
                updateSnapshot(KeystoreEvent.ToastMessage(feedback)) {
                    it.copy(remoteBusy = false, remoteStatusText = feedback)
                }
                return@runNet
            }
            val snap = try {
                PcControlClient.execute(appCtx, KeyVault.resolvePcIp(appCtx).orEmpty(), command, approval = approval)
            } catch (e: Exception) {
                RemoteStatusSnapshot.failure("${e.javaClass.simpleName}: ${e.message ?: "未知错误"}")
            }
            val serverMsg = snap.message?.trim()?.takeIf { it.isNotEmpty() }
            val label = when {
                !snap.ok -> serverMsg ?: "指令执行失败"
                serverMsg != null -> serverMsg
                command == RemoteCommand.UNLOCK_ONCE -> "已发送一键解锁信号"
                command == RemoteCommand.LOCK_NOW -> "已发送锁屏指令"
                command == RemoteCommand.KEEP_ALIVE_15M -> {
                    val mins = ((snap.keepAliveSeconds + 59) / 60).coerceAtLeast(1)
                    "已开启临时保持约 ${mins} 分钟"
                }
                else -> "状态：${snap.state}"
            }
            val feedback = snap.transport?.let { "[$it] $label" } ?: label
            updateSnapshot(KeystoreEvent.ToastMessage(feedback)) {
                it.copy(remoteBusy = false, remoteStatusText = feedback)
            }
        }
    }

    fun syncClipboard(
        context: Context,
        op: Byte,
        pushText: String?,
        silent: Boolean = false,
    ) {
        val appCtx = context.applicationContext
        if (snapshot.clipboardBusy) return
        updateSnapshot {
            it.copy(
                clipboardBusy = true,
                clipboardStatusText = if (op == ClipboardSyncClient.OP_PUSH_AND_PULL) "正在同步剪贴板…" else "正在拉取电脑剪贴板…",
            )
        }
        runNet {
            val host = resolveOrDiscoverHost(appCtx)
            if (host.isNullOrBlank()) {
                val evt = if (!silent) KeystoreEvent.ToastMessage("未发现电脑 IP，请先在首页填写或连接同一 Wi-Fi") else null
                updateSnapshot(evt) {
                    it.copy(clipboardBusy = false, clipboardStatusText = "未发现电脑 IP")
                }
                return@runNet
            }
            val outcome = ClipboardSyncClient.syncAndApply(
                context = appCtx,
                host = host,
                op = op,
                textToPush = pushText,
                onLateWriteFinished = { ok, remoteText ->
                    val lateMsg = if (ok) "已从电脑同步最新剪贴板" else "写入手机剪贴板失败，请重试"
                    updateSnapshot(KeystoreEvent.ToastMessage(lateMsg)) {
                        it.copy(
                            clipboardStatusText = lateMsg,
                            clipboardPreview = if (ok) remoteText else it.clipboardPreview,
                        )
                    }
                },
            )
            val res = outcome.syncResult
            val appliedRemote = outcome.appliedRemote
            val applyPending = outcome.applyPending
            val writeFailed = res.ok && res.hasRemoteText && res.remoteText != null && !appliedRemote && !applyPending
            val msg = when {
                applyPending -> "正在写入手机剪贴板，结果待确认"
                writeFailed -> "写入手机剪贴板失败，请重试"
                else -> res.message ?: if (res.ok) "同步完成" else "同步失败"
            }
            val preview = when {
                appliedRemote && res.remoteText != null -> res.remoteText
                !pushText.isNullOrEmpty() && res.ok -> pushText
                else -> snapshot.clipboardPreview
            }
            val evt = if (!silent || appliedRemote || writeFailed) KeystoreEvent.ToastMessage(msg) else null
            updateSnapshot(evt) {
                it.copy(
                    clipboardBusy = false,
                    clipboardStatusText = msg,
                    clipboardPreview = preview,
                )
            }
        }
    }

    fun sendFileUris(context: Context, uris: List<Uri>, targetProfile: KeyVault.SavedPcProfile? = null) {
        val appCtx = context.applicationContext
        if (uris.isEmpty() || snapshot.interconnectBusy) return
        val total = uris.size
        updateSnapshot {
            it.copy(
                interconnectBusy = true,
                interconnectProgress = 0f,
                interconnectProgressText = if (total > 1) "准备发送 $total 个文件…" else "正在加密发送文件…",
                interconnectStatusText = "正在加密发送文件…",
            )
        }
        runNet {
            if (targetProfile != null && !activateTarget(appCtx, targetProfile)) return@runNet
            val host = resolveOrDiscoverHost(appCtx, targetProfile?.ip)
            if (host.isNullOrBlank()) {
                updateSnapshot(KeystoreEvent.ToastMessage("未发现电脑 IP，请先连接同一 Wi-Fi 或设置电脑 IP")) {
                    it.copy(
                        interconnectBusy = false,
                        interconnectProgress = null,
                        interconnectProgressText = null,
                        interconnectStatusText = "未发现电脑 IP",
                    )
                }
                return@runNet
            }

            var succeeded = 0
            var failed = 0
            var lastErrorMsg: String? = null

            for ((index, uri) in uris.withIndex()) {
                var displayName = "syno_file_${index + 1}.bin"
                var fileSize = -1L
                try {
                    appCtx.contentResolver.query(
                        uri,
                        arrayOf(android.provider.OpenableColumns.DISPLAY_NAME, android.provider.OpenableColumns.SIZE),
                        null,
                        null,
                        null
                    )?.use { c ->
                        if (c.moveToFirst()) {
                            c.getString(0)?.takeIf { it.isNotBlank() }?.let { displayName = it }
                            if (!c.isNull(1)) {
                                fileSize = c.getLong(1)
                            }
                        }
                    }
                } catch (_: Exception) {
                }

                updateSnapshot {
                    it.copy(
                        interconnectProgress = (index.toFloat() / total.toFloat()).coerceIn(0f, 1f),
                        interconnectProgressText = "正在发送 (${index + 1}/$total): $displayName",
                    )
                }

                val res = try {
                    if (fileSize > InterconnectClient.MAX_STREAM_FILE_BYTES) {
                        InterconnectResult(ok = false, message = "$displayName 超过 2GB 上限")
                    } else if (fileSize in 0L..InterconnectClient.STREAM_THRESHOLD_BYTES.toLong()) {
                        val bytes = appCtx.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                        if (bytes == null) {
                            InterconnectResult(ok = false, message = "无法读取文件: $displayName")
                        } else {
                            InterconnectClient.sendFile(appCtx, host, displayName, bytes)
                        }
                    } else {
                        var lastReported = -1f
                        InterconnectClient.sendFileStream(
                            context = appCtx,
                            host = host,
                            fileName = displayName,
                            uri = uri,
                            totalSize = fileSize,
                            onProgress = { frac ->
                                if (frac - lastReported >= 0.01f || frac >= 1f) {
                                    lastReported = frac
                                    val overall = ((index.toFloat() + frac) / total.toFloat()).coerceIn(0f, 1f)
                                    val pct = (frac * 100f).toInt().coerceIn(0, 100)
                                    updateSnapshot {
                                        it.copy(
                                            interconnectProgress = overall,
                                            interconnectProgressText = "正在发送 (${index + 1}/$total): $displayName ($pct%)",
                                        )
                                    }
                                }
                            },
                        )
                    }
                } catch (e: Exception) {
                    InterconnectResult(ok = false, message = "发送异常: ${e.message ?: e.javaClass.simpleName}")
                }

                if (res.ok) {
                    succeeded++
                } else {
                    failed++
                    lastErrorMsg = res.message
                }

                updateSnapshot {
                    it.copy(
                        interconnectProgress = ((index + 1).toFloat() / total.toFloat()).coerceIn(0f, 1f),
                        interconnectProgressText = "已处理 ${index + 1}/$total: $displayName",
                    )
                }
            }

            val targetLabel = targetProfile?.name ?: "电脑"
            val summary = when {
                total == 1 && succeeded == 1 -> "文件已加密发送到$targetLabel（下载/SynoConnect）"
                total == 1 -> lastErrorMsg ?: "发送失败"
                failed == 0 -> "已成功发送 $succeeded/$total 个文件到$targetLabel（下载/SynoConnect）"
                else -> "已发送 $succeeded 个，失败 $failed 个${lastErrorMsg?.let { "（$it）" } ?: ""}"
            }
            updateSnapshot(KeystoreEvent.ToastMessage(summary)) {
                it.copy(
                    interconnectBusy = false,
                    interconnectProgress = null,
                    interconnectProgressText = null,
                    interconnectStatusText = summary,
                )
            }
        }
    }

    fun sendSharedText(
        context: Context,
        text: String,
        openAsUrl: Boolean,
        targetProfile: KeyVault.SavedPcProfile? = null,
    ) {
        val appCtx = context.applicationContext
        if (snapshot.interconnectBusy) return
        updateSnapshot { it.copy(interconnectBusy = true, interconnectStatusText = "正在发送到电脑…") }
        runNet {
            if (targetProfile != null && !activateTarget(appCtx, targetProfile)) return@runNet
            val host = resolveOrDiscoverHost(appCtx, targetProfile?.ip)
            if (host.isNullOrBlank()) {
                updateSnapshot(KeystoreEvent.ToastMessage("未发现电脑 IP，请先连接同一 Wi-Fi 或设置电脑 IP")) {
                    it.copy(interconnectBusy = false, interconnectStatusText = "未发现电脑 IP")
                }
                return@runNet
            }
            val targetLabel = targetProfile?.name ?: "电脑"
            val msg = if (openAsUrl) {
                val res = InterconnectClient.openUrlOnPc(appCtx, host, text)
                if (res.ok) "已推送链接，${targetLabel}浏览器将打开" else (res.message ?: "推送链接失败")
            } else {
                val res = ClipboardSyncClient.sync(
                    context = appCtx,
                    host = host,
                    op = ClipboardSyncClient.OP_PUSH_AND_PULL,
                    textToPush = text,
                    lastSeenPcSeq = appCtx.lastSeenPcClipboardSeq,
                )
                if (res.ok) "已同步文本到${targetLabel}剪贴板" else (res.message ?: "发送文本失败")
            }
            updateSnapshot(KeystoreEvent.ToastMessage(msg)) {
                it.copy(interconnectBusy = false, interconnectStatusText = msg)
            }
        }
    }

    fun sendMedia(context: Context, action: Byte) {
        val appCtx = context.applicationContext
        runNet {
            val host = resolveOrDiscoverHost(appCtx) ?: return@runNet
            val res = InterconnectClient.sendMediaControl(appCtx, host, action)
            if (!res.ok) {
                updateSnapshot(KeystoreEvent.ToastMessage(res.message ?: "控制失败")) { it }
            }
        }
    }

    fun sendUrl(context: Context, url: String) {
        val appCtx = context.applicationContext
        runNet {
            val host = resolveOrDiscoverHost(appCtx)
            if (host.isNullOrBlank()) {
                updateSnapshot(KeystoreEvent.ToastMessage("未发现电脑 IP")) { it }
                return@runNet
            }
            val res = InterconnectClient.openUrlOnPc(appCtx, host, url)
            val msg = if (res.ok) "已推送链接，电脑浏览器将打开" else (res.message ?: "推送失败")
            updateSnapshot(KeystoreEvent.ToastMessage(msg)) {
                it.copy(interconnectStatusText = msg)
            }
        }
    }

    fun checkForUpdate(context: Context) {
        val appCtx = context.applicationContext
        if (snapshot.updateBusy) return
        updateSnapshot { it.copy(updateBusy = true, updateStatusText = "正在检查更新…") }
        runNet {
            val pi = appCtx.packageManager.getPackageInfo(appCtx.packageName, 0)
            val curCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pi.longVersionCode.toInt() else @Suppress("DEPRECATION") pi.versionCode
            val curName = pi.versionName ?: "3.32"
            val host = resolveOrDiscoverHost(appCtx)
            var p2pCandidate: InterconnectClient.AppUpdateCheckResult? = null
            var fallbackP2p: InterconnectClient.AppUpdateCheckResult? = null
            val includeBeta = appCtx.getSharedPreferences("updates", 0).getBoolean("beta", true)
            // Legacy LAN manifests do not carry a trustworthy channel marker.
            if (includeBeta && !host.isNullOrBlank()) {
                updateSnapshot { it.copy(updateStatusText = "正在向配对电脑 ($host) 检查更新…") }
                val p2pRes = InterconnectClient.checkAppUpdate(appCtx, host, curCode, curName)
                if (p2pRes.ok) {
                    if (p2pRes.hasUpdate) {
                        p2pCandidate = p2pRes
                    } else {
                        fallbackP2p = p2pRes
                    }
                }
            }
            updateSnapshot { it.copy(updateStatusText = "正在检查 GitHub 和 Gitee 正式版更新…") }
            val ghRes = InterconnectClient.checkGitHubAppUpdate(curName, curCode, includeBeta = false)
            val useGhOverP2p = ghRes.ok && ghRes.hasUpdate && (
                p2pCandidate == null ||
                    InterconnectClient.compareVersionNames(ghRes.versionName, p2pCandidate.versionName) > 0 ||
                    (InterconnectClient.compareVersionNames(ghRes.versionName, p2pCandidate.versionName) == 0 &&
                        ghRes.versionCode > p2pCandidate.versionCode)
                )
            val (res, sourceLabel) = when {
                useGhOverP2p -> ghRes to "来自在线发布渠道"
                p2pCandidate != null -> p2pCandidate to "来自 $host"
                ghRes.ok -> ghRes to "来自在线发布渠道"
                fallbackP2p != null -> fallbackP2p to "来自 $host"
                else -> ghRes to "来自在线发布渠道"
            }
            if (!res.ok) {
                val msg = res.message ?: "检查更新失败"
                updateSnapshot(KeystoreEvent.ToastMessage(msg)) {
                    it.copy(updateBusy = false, updateStatusText = msg)
                }
            } else if (!res.hasUpdate) {
                val msg = res.message ?: "当前已是最新版本 ($curName)"
                updateSnapshot(KeystoreEvent.ToastMessage(msg)) {
                    it.copy(updateBusy = false, updateStatusText = msg, availableUpdate = null)
                }
            } else {
                updateSnapshot {
                    it.copy(
                        updateBusy = false,
                        updateStatusText = "发现新版本 ${res.versionName}（$sourceLabel）",
                        availableUpdate = res
                    )
                }
            }
        }
    }

    fun dismissUpdateDialog() {
        updateSnapshot { it.copy(availableUpdate = null) }
    }

    fun downloadAndInstallUpdate(context: Context, info: InterconnectClient.AppUpdateCheckResult) {
        val appCtx = context.applicationContext
        if (snapshot.updateBusy) return
        val fromGitHub = !info.downloadUrl.isNullOrBlank()
        if (!InterconnectClient.validUpdateHash(info.sha256)) {
            val msg = "缺少有效的 SHA-256 校验值，已停止更新"
            updateSnapshot(KeystoreEvent.ToastMessage(msg)) { it.copy(updateBusy = false, updateStatusText = msg) }
            return
        }
        updateSnapshot {
            it.copy(
                updateBusy = true,
                updateProgress = 0f,
                updateStatusText = if (fromGitHub) "正在连接发布渠道下载 v${info.versionName}…" else "正在通过 Wi-Fi Direct / P2P 下载 v${info.versionName}…"
            )
        }
        runNet {
            val apk = if (fromGitHub) {
                InterconnectClient.downloadGitHubApk(appCtx, info.downloadUrl!!, info.sha256, info.fileSize) { done, total ->
                    val text = if (total > 0L) {
                        val pct = ((done * 100L) / total).toInt().coerceIn(0, 100)
                        "正在下载 v${info.versionName}… $pct% (${"%.1f".format(done / 1048576.0)} / ${"%.1f".format(total / 1048576.0)} MB)"
                    } else {
                        "正在下载 v${info.versionName}… ${"%.1f".format(done / 1048576.0)} MB"
                    }
                    val ratio = if (total > 0L) (done.toFloat() / total.toFloat()).coerceIn(0f, 1f) else null
                    updateSnapshot { it.copy(updateProgress = ratio, updateStatusText = text) }
                }
            } else {
                val host = resolveOrDiscoverHost(appCtx)
                if (host.isNullOrBlank()) {
                    updateSnapshot(KeystoreEvent.ToastMessage("未发现配对电脑 IP")) {
                        it.copy(updateBusy = false, updateProgress = null, updateStatusText = "未发现配对电脑 IP")
                    }
                    return@runNet
                }
                InterconnectClient.downloadAppUpdate(appCtx, host, info.sha256, info.fileSize)
            }
            if (apk == null) {
                updateSnapshot(KeystoreEvent.ToastMessage("下载更新失败或校验不通过")) {
                    it.copy(updateBusy = false, updateProgress = null, updateStatusText = "下载失败")
                }
                return@runNet
            }
            if (!InterconnectClient.matchesInstalledApp(appCtx, apk, info)) {
                apk.delete()
                val msg = "安装包的包名、版本或签名校验失败，已停止更新"
                updateSnapshot(KeystoreEvent.ToastMessage(msg)) { it.copy(updateBusy = false, updateProgress = null, updateStatusText = msg) }
                return@runNet
            }
            if (appCtx.rootSilentUpdate && RootHelper.isRootAvailable()) {
                updateSnapshot { it.copy(updateProgress = 1f, updateStatusText = "检测到 Root，正在静默安装 v${info.versionName}…") }
                val suRes = RootHelper.silentInstallUpdate(appCtx, apk)
                if (suRes.ok) {
                    updateSnapshot(KeystoreEvent.ToastMessage("正在通过 Root 静默安装，完成后自动重启")) {
                        it.copy(updateBusy = false, updateProgress = null, availableUpdate = null, updateStatusText = suRes.stdout)
                    }
                    return@runNet
                }
            }
            updateSnapshot {
                it.copy(updateBusy = false, updateProgress = null, availableUpdate = null, updateStatusText = "下载完成，正在拉起安装…")
            }
            Handler(Looper.getMainLooper()).post {
                try {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !appCtx.packageManager.canRequestPackageInstalls()) {
                        Toast.makeText(appCtx, "请先开启「允许安装未知应用」权限后重试", Toast.LENGTH_LONG).show()
                        val permIntent = Intent(
                            android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                            Uri.parse("package:${appCtx.packageName}")
                        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        appCtx.startActivity(permIntent)
                        return@post
                    }
                    val uri = androidx.core.content.FileProvider.getUriForFile(
                        appCtx,
                        "${appCtx.packageName}.fileprovider",
                        apk
                    )
                    val intent = Intent(Intent.ACTION_VIEW).apply {
                        setDataAndType(uri, "application/vnd.android.package-archive")
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    appCtx.startActivity(intent)
                } catch (e: Exception) {
                    Toast.makeText(appCtx, "拉起安装失败: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }
        }
    }
}

class UnlockApproval internal constructor(val binding: KeyVault.BindingSnapshot, val deadline: Long)

class MainActivity : ComponentActivity() {
    private var pendingDirect: String? = null
    private val directPermission = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { grants ->
        val code = pendingDirect
        pendingDirect = null
        if (code != null && grants.values.all { it }) DirectWifi.start(this, code)
        else toast("未获得直连权限，请允许附近设备或精确位置权限后重新扫码")
    }

    private fun joinDirect(code: String) {
        if (android.os.Build.VERSION.SDK_INT < 29) return toast("无线直连需要 Android 10 或以上")
        if (!DirectWifi.accepts(code)) return toast("无效的直连二维码")
        if (!KeyVault.isPaired(this)) return toast("请先配对电脑")
        pendingDirect = code
        directPermission.launch(if (android.os.Build.VERSION.SDK_INT >= 33)
            arrayOf(android.Manifest.permission.NEARBY_WIFI_DEVICES)
        else arrayOf(android.Manifest.permission.ACCESS_COARSE_LOCATION, android.Manifest.permission.ACCESS_FINE_LOCATION))
    }
    private var pendingUnlock: KeyVault.BindingSnapshot? = null
    private val confirmUnlock = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val target = pendingUnlock ?: return@registerForActivityResult
        pendingUnlock = null
        if (result.resultCode != android.app.Activity.RESULT_OK || !KeyVault.isBindingCurrent(this, target)) {
            toast("验证已取消或配对已变化，未发送解锁指令")
            return@registerForActivityResult
        }
        KeystoreWorker.sendRemoteCommand(this, RemoteCommand.UNLOCK_ONCE,
            UnlockApproval(target, android.os.SystemClock.elapsedRealtime() + 30000))
    }

    @Suppress("DEPRECATION")
    private fun requestUnlock() {
        if (pendingUnlock != null) return
        val km = getSystemService(android.app.KeyguardManager::class.java)
        val intent = km?.createConfirmDeviceCredentialIntent("确认解锁电脑", "验证手机身份后，仅向当前配对电脑发送一次解锁请求")
        if (intent == null || !km.isDeviceSecure) {
            toast("请先设置手机锁屏密码")
            return
        }
        pendingUnlock = KeyVault.captureBindingSnapshot(this) ?: run { toast("请先配对电脑"); return }
        try { confirmUnlock.launch(intent) }
        catch (_: Exception) { pendingUnlock = null; toast("无法启动系统验证，已取消解锁") }
    }
    private val uiStore = AppUiStore()
    private val timeFormat = SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault())
    private val uiHandler = Handler(Looper.getMainLooper())
    private val bgRefreshExecutor = java.util.concurrent.Executors.newSingleThreadExecutor()
    @Volatile
    private var refreshScheduled = false
    private var pendingFocusClipboardSync = false
    private val serviceStateListener: () -> Unit = {
        if (!refreshScheduled) {
            refreshScheduled = true
            uiHandler.postDelayed({
                refreshScheduled = false
                refreshState(includeKeystore = false)
            }, 250L)
        }
    }
    private val keystoreListener: (KeystoreSnapshot, KeystoreEvent?) -> Unit = { snap, ev ->
        if (!isDestroyed && !isFinishing) {
            applyKeystoreSnapshot(snap, ev)
        }
    }

    private var pendingFileTargetProfile: KeyVault.SavedPcProfile? = null

    private val openShareFileLauncher = registerForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        val profile = pendingFileTargetProfile
        pendingFileTargetProfile = null
        if (uris.isNotEmpty()) {
            KeystoreWorker.sendFileUris(this, uris, profile)
        }
    }

    companion object {
        private const val REQ_PERMISSIONS = 1
        private const val REQ_CAMERA = 2
        private val rootProbeInFlight = AtomicBoolean(false)
        @Volatile
        private var rootAutoProbeDone = false
        @Volatile
        private var featurePermPromptDone = false
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        refreshState(includeKeystore = true)
        handleIncomingIntent(intent)
        if (!with(KeyVault) { onboardingCompleted }) {
            uiStore.chrome.updateIfChanged { it.copy(showOnboarding = true) }
        }
        if (!featurePermPromptDone && KeyVault.isPaired(this)) {
            featurePermPromptDone = true
            requestEnabledFeaturePermissionsIfMissing()
        }

        setContent {
            val activeThemeMode by remember { derivedStateOf { uiStore.chrome.value.themeMode } }
            BtProximityTheme(themeMode = activeThemeMode) {
                BtProximityApp(
                    store = uiStore,
                    onRefresh = { refreshState(includeKeystore = true) },
                    onToggleService = {
                        val home = uiStore.home.value
                        if (home.serviceRunning) {
                            stopService(Intent(this, ProximityService::class.java))
                            toast("正在停止服务")
                        } else {
                            if (!home.paired) {
                                toast("请先完成扫码配对")
                            } else if (!home.blePermGranted) {
                                requestCorePermissions()
                            } else {
                                try {
                                    ContextCompat.startForegroundService(
                                        this,
                                        Intent(this, ProximityService::class.java)
                                    )
                                    toast("已启动服务")
                                } catch (e: Exception) {
                                    uiStore.chrome.updateIfChanged {
                                        it.copy(
                                            errorDialogTitle = "启动服务失败",
                                            errorDialogMsg = "${e.javaClass.simpleName}: ${e.message ?: "请检查蓝牙与通知权限"}"
                                        )
                                    }
                                }
                            }
                        }
                        scheduleRefresh(300L)
                    },
                    onScanQr = ::startQrScan,
                    onPasteFromClipboard = { readClipboardText() },
                    onManualPair = ::pairFromText,
                    onExportV2PublicKey = ::exportV2PublicKey,
                    onCopyV2PublicKey = ::copyV2PublicKey,
                    onRequestUnpair = { uiStore.chrome.updateIfChanged { it.copy(showUnpairDialog = true) } },
                    onConfirmUnpair = {
                        uiStore.chrome.updateIfChanged { it.copy(showUnpairDialog = false) }
                        KeystoreWorker.unpair(this)
                        refreshState(includeKeystore = false)
                        scheduleRefresh(300L)
                    },
                    onRemoteCommand = { cmd ->
                        if (cmd == RemoteCommand.UNLOCK_ONCE) requestUnlock()
                        else KeystoreWorker.sendRemoteCommand(this, cmd)
                    },
                    onSyncClipboard = { push ->
                        triggerClipboardSync(pushFromPhone = push, silent = false)
                    },
                    onSavePcIp = { ip ->
                        val cleaned = ip.trim().takeIf { it.isNotEmpty() }
                        manualPcIp = cleaned
                        refreshState(includeKeystore = false)
                        toast(if (cleaned != null) "已手动指定电脑 IP: $cleaned" else "已清除手动电脑 IP，恢复自动发现")
                    },
                    onDismissUnpair = { uiStore.chrome.updateIfChanged { it.copy(showUnpairDialog = false) } },
                    onToggleRequireUnlocked = { v ->
                        requireUnlocked = v
                        refreshState(includeKeystore = false)
                    },
                    onToggleAutoStart = { v ->
                        autoStartOnBoot = v
                        refreshState(includeKeystore = false)
                    },
                    onToggleP2pEnabled = { v ->
                        p2pEnabled = v
                        if (ProximityService.isRunning) {
                            try {
                                startService(
                                    Intent(this, ProximityService::class.java)
                                        .setAction(ProximityService.ACTION_SYNC_P2P)
                                )
                            } catch (_: Exception) {
                            }
                        }
                        refreshState(includeKeystore = false)
                        scheduleRefresh(200L)
                    },
                    onToggleLowBatteryGuard = { v ->
                        lowBatteryGuardEnabled = v
                        syncBatteryGuard()
                        refreshState(includeKeystore = false)
                    },
                    onChangeLowBatteryThreshold = { pct ->
                        lowBatteryThreshold = pct
                        syncBatteryGuard()
                        refreshState(includeKeystore = false)
                    },
                    onToggleAutoClipboardSync = { v ->
                        autoClipboardSync = v
                        refreshState(includeKeystore = false)
                    },
                    onToggleBgClipboardAutoRelay = { v ->
                        bgClipboardAutoRelay = v
                        refreshState(includeKeystore = false)
                    },
                    onChangeThemeMode = { mode ->
                        themeMode = mode
                        refreshState(includeKeystore = false)
                    },
                    onRequestPermissions = ::requestCorePermissions,
                    onRequestBatteryWhitelist = ::requestBatteryWhitelist,
                    onOpenAppDetails = ::openAppDetails,
                    onOpenXiaomiAutostart = ::openXiaomiAutostart,
                    onSendFileToPc = {
                        pendingFileTargetProfile = null
                        try {
                            openShareFileLauncher.launch(arrayOf("*/*"))
                        } catch (_: Exception) {
                            toast("未找到系统文件选择器")
                        }
                    },
                    onShareFileToChosenPc = {
                        uiStore.chrome.updateIfChanged { it.copy(showPickDeviceForFileDialog = true) }
                    },
                    onConfirmPickDeviceForFile = { profile ->
                        uiStore.chrome.updateIfChanged { it.copy(showPickDeviceForFileDialog = false) }
                        pendingFileTargetProfile = profile
                        try {
                            openShareFileLauncher.launch(arrayOf("*/*"))
                        } catch (_: Exception) {
                            pendingFileTargetProfile = null
                            toast("未找到系统文件选择器")
                        }
                    },
                    onDismissPickDeviceForFile = {
                        uiStore.chrome.updateIfChanged { it.copy(showPickDeviceForFileDialog = false) }
                    },
                    onConfirmPendingShare = { payload, profile, openAsUrl ->
                        uiStore.chrome.updateIfChanged { it.copy(pendingShare = null) }
                        when {
                            payload.uris.isNotEmpty() -> KeystoreWorker.sendFileUris(this, payload.uris, profile)
                            !payload.text.isNullOrBlank() -> KeystoreWorker.sendSharedText(this, payload.text, openAsUrl, profile)
                            else -> toast("分享内容为空")
                        }
                    },
                    onDismissPendingShare = {
                        uiStore.chrome.updateIfChanged { it.copy(pendingShare = null) }
                    },
                    onSendUrlToPc = { url -> KeystoreWorker.sendUrl(this, url) },
                    onMediaControl = { act -> KeystoreWorker.sendMedia(this, act) },
                    onToggleNotifMirror = { v ->
                        notificationMirrorEnabled = v
                        if (v) {
                            if (!SynoNotificationService.isListenerPermissionGranted(this)) {
                                toast("请点击「系统通知使用权设置」勾选 SynoConnect 通知镜像")
                            } else {
                                SynoNotificationService.requestRebindIfEnabled(this)
                                scheduleRefresh(600L)
                            }
                        }
                        refreshState(includeKeystore = false)
                    },
                    onOpenNotifListenerSettings = {
                        try {
                            startActivity(Intent(android.provider.Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS))
                        } catch (_: Exception) {
                            openAppDetails()
                        }
                    },
                    onSendTestNotification = {
                        if (!uiStore.interconnect.value.notifTestBusy) {
                            uiStore.interconnect.updateIfChanged { it.copy(notifTestBusy = true) }
                            SynoNotificationService.sendTestNotification(this) { ok, msg ->
                                runOnUiThread {
                                    if (!isDestroyed && !isFinishing) {
                                        uiStore.interconnect.updateIfChanged {
                                            it.copy(
                                                notifTestBusy = false,
                                                notifLastStatus = msg,
                                            )
                                        }
                                        toast(if (ok) "测试通知已发送到电脑，请检查 Windows 通知中心" else msg)
                                    }
                                }
                            }
                        }
                    },
                    onRebindNotifListener = {
                        if (!SynoNotificationService.isListenerPermissionGranted(this)) {
                            toast("尚未授予系统通知使用权，请先在系统设置中勾选")
                        } else {
                            val ok = SynoNotificationService.forceRebind(this)
                            toast(if (ok) "已请求系统重新绑定通知监听服务" else "请求重绑失败，请重新勾选通知使用权")
                            scheduleRefresh(800L)
                        }
                    },
                    onSavePcProfile = { name ->
                        KeystoreWorker.saveCurrentPcProfile(this, name)
                        scheduleRefresh(300L)
                    },
                    onSwitchPcProfile = { profile ->
                        KeystoreWorker.switchPcProfile(this, profile)
                        scheduleRefresh(300L)
                    },
                    onRenamePcProfile = { profile, newName ->
                        if (KeyVault.renameSavedPc(this, profile.pcIdB64, newName)) {
                            toast("已重命名为「${newName.trim()}」")
                            refreshState(includeKeystore = false)
                        }
                    },
                    onRejectSuggestedModel = { profile ->
                        if (KeyVault.rejectSuggestedModel(this, profile.pcIdB64)) {
                            toast("已保留「${profile.name}」")
                            refreshState(includeKeystore = false)
                        }
                    },
                    onUnbindPcProfile = { profile ->
                        bgRefreshExecutor.execute {
                            val pcNotified = KeyVault.captureUnbindSnapshot(applicationContext, profile)?.let { InterconnectClient.notifyPcBeforeUnbinding(applicationContext, it) } ?: false
                            KeyVault.unbindSavedPc(this, profile.pcIdB64)
                            val stillPaired = KeyVault.isPaired(this)
                            if (!stillPaired) {
                                stopService(Intent(this, ProximityService::class.java))
                            }
                            runOnUiThread {
                                if (!isDestroyed && !isFinishing) {
                                    val notice = if (pcNotified) "已解绑「${profile.name}」，电脑已收到通知" else "已在本机解绑，电脑未确认"
                                    toast(notice)
                                    refreshState(includeKeystore = true)
                                }
                            }
                        }
                    },
                    onShowOnboarding = {
                        uiStore.chrome.updateIfChanged { it.copy(showOnboarding = true) }
                    },
                    onDismissOnboarding = {
                        with(KeyVault) { onboardingCompleted = true }
                        uiStore.chrome.updateIfChanged { it.copy(showOnboarding = false) }
                    },
                    onToggleMirror = {
                        if (RootMirrorClient.isMirroring) {
                            RootMirrorClient.stop()
                            toast("已停止投屏")
                            refreshState(includeKeystore = false)
                        } else {
                            val host = KeyVault.resolvePcIp(this)
                            if (host.isNullOrBlank()) {
                                toast("未发现电脑 IP，请先连接或保存电脑")
                            } else {
                                RootMirrorClient.startAsync(this, host) { msg ->
                                    runOnUiThread {
                                        if (!isDestroyed && !isFinishing) {
                                            toast(msg)
                                            refreshState(includeKeystore = false)
                                        }
                                    }
                                }
                                refreshState(includeKeystore = false)
                            }
                        }
                    },
                    onCheckAppUpdate = { KeystoreWorker.checkForUpdate(this) },
                    onInstallAppUpdate = { info -> KeystoreWorker.downloadAndInstallUpdate(this, info) },
                    onDismissAppUpdate = { KeystoreWorker.dismissUpdateDialog() },
                    onToggleRootSilentUpdate = { v ->
                        rootSilentUpdate = v
                        refreshState(includeKeystore = false)
                    },
                    onRecheckRoot = {
                        uiStore.settings.updateIfChanged { it.copy(rootBusy = true, rootStatusText = "正在检测 su 权限…") }
                        bgRefreshExecutor.execute {
                            val hasRoot = RootHelper.isRootAvailable(forceRecheck = true)
                            runOnUiThread {
                                uiStore.settings.updateIfChanged {
                                    it.copy(
                                        rootBusy = false,
                                        rootAvailable = hasRoot,
                                        rootStatusText = if (hasRoot) "已获取 Root 权限（uid=0）" else "未检测到 Root 权限或已拒绝授权"
                                    )
                                }
                            }
                        }
                    },
                    onRootGrantKeepAlive = {
                        uiStore.settings.updateIfChanged { it.copy(rootBusy = true, rootStatusText = "正在配置电池白名单 / 后台保活 / 通知监听…") }
                        bgRefreshExecutor.execute {
                            val res = RootHelper.grantAllKeepAlive(packageName)
                            runOnUiThread {
                                val msg = if (res.ok) "已一键开启电池白名单、后台保活、剪切板与通知监听" else "Root 执行失败: ${res.stderr.ifBlank { res.stdout }}"
                                uiStore.settings.updateIfChanged { it.copy(rootBusy = false, rootStatusText = msg) }
                                toast(msg)
                                refreshState(includeKeystore = false)
                            }
                        }
                    },
                    onRootGrantClipboard = {
                        uiStore.settings.updateIfChanged { it.copy(rootBusy = true, rootStatusText = "正在授予 AppOps 后台剪切板权限…") }
                        bgRefreshExecutor.execute {
                            val res = RootHelper.grantBackgroundClipboard(packageName)
                            runOnUiThread {
                                val msg = if (res.ok) "已通过 AppOps 授予后台读写剪切板权限" else "Root 执行失败: ${res.stderr.ifBlank { res.stdout }}"
                                uiStore.settings.updateIfChanged { it.copy(rootBusy = false, rootStatusText = msg) }
                                toast(msg)
                            }
                        }
                    },
                    onDismissErrorDialog = {
                        uiStore.chrome.updateIfChanged { it.copy(errorDialogTitle = null, errorDialogMsg = null) }
                    }
                )
            }
        }
        requestRootAsync(12_000L)
    }

    private fun requestRootAsync(timeoutMs: Long) {
        // 每个进程只自动探测一次，且同一时间只允许一个 su 探测：
        // 原实现 onCreate(12s) 与 onResume(4s) 同时启动 su → 首次启动弹两次 Magisk 授权框，
        // 4s 探测还会在授权框显示期间 destroyForcibly；授权框导致 pause/resume 后又会再次探测。
        if (rootAutoProbeDone || !rootProbeInFlight.compareAndSet(false, true)) return
        Thread({
            val hasRoot = try {
                RootHelper.isRootAvailable(forceRecheck = true, timeoutMs = timeoutMs)
            } finally {
                rootAutoProbeDone = true
                rootProbeInFlight.set(false)
            }
            uiHandler.post {
                if (!isDestroyed && !isFinishing) {
                    uiStore.settings.updateIfChanged {
                        it.copy(
                            rootAvailable = hasRoot,
                            rootStatusText = if (hasRoot) "已获取 Root 权限（uid=0）" else it.rootStatusText
                        )
                    }
                }
            }
        }, "btp-root-init").apply {
            isDaemon = true
            start()
        }
    }

    override fun onStart() {
        super.onStart()
        KeystoreWorker.attach(keystoreListener)
    }

    override fun onResume() {
        super.onResume()
        ProximityService.isAppInForeground = true
        ProximityService.onStateChanged = serviceStateListener
        SynoNotificationService.onStatusChanged = serviceStateListener
        RootMirrorClient.addStateListener(serviceStateListener)
        refreshState(includeKeystore = true)
        if (autoClipboardSync && KeystoreWorker.snapshot.paired) {
            triggerClipboardSync(pushFromPhone = true, silent = true)
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        // 用已缓存的 Keystore 快照判断配对状态：KeyVault.isPaired 持有 KeyVault 全局锁并做 Keystore Binder 调用，
        // 会在主线程上排队等待 BLE 挑战签名 / 配对等操作，造成每次获得焦点时卡顿甚至 ANR
        if (!hasFocus) {
            pendingFocusClipboardSync = false
            return
        }
        if (!autoClipboardSync) return
        if (KeystoreWorker.snapshot.paired) {
            triggerClipboardSync(pushFromPhone = true, silent = true)
        } else {
            // 冷启动时 Keystore 快照可能尚未加载完成：等快照到达后再补一次同步
            pendingFocusClipboardSync = true
        }
    }

    private fun triggerClipboardSync(pushFromPhone: Boolean, silent: Boolean) {
        val text = if (pushFromPhone) {
            readClipboardText(showEmptyToast = !silent)?.takeUnless {
                BtpProtocol.isPairingSecretText(it) || it.startsWith("btp2pub:", ignoreCase = true)
            }
        } else {
            null
        }
        if (ProximityService.isRunning) {
            try {
                startService(
                    Intent(this, ProximityService::class.java)
                        .setAction(ProximityService.ACTION_SYNC_CLIPBOARD)
                        .putExtra(ProximityService.EXTRA_CLIPBOARD_TEXT, text)
                )
                return
            } catch (_: Exception) {
            }
        }
        val op = if (pushFromPhone && !text.isNullOrEmpty()) {
            ClipboardSyncClient.OP_PUSH_AND_PULL
        } else {
            ClipboardSyncClient.OP_PULL_ONLY
        }
        KeystoreWorker.syncClipboard(this, op, text, silent)
    }

    override fun onPause() {
        ProximityService.isAppInForeground = false
        RootMirrorClient.removeStateListener(serviceStateListener)
        if (ProximityService.onStateChanged === serviceStateListener) {
            ProximityService.onStateChanged = null
        }
        if (SynoNotificationService.onStatusChanged === serviceStateListener) {
            SynoNotificationService.onStatusChanged = null
        }
        super.onPause()
    }

    override fun onStop() {
        KeystoreWorker.detach(keystoreListener)
        super.onStop()
    }

    override fun onDestroy() {
        uiHandler.removeCallbacksAndMessages(null)
        RootMirrorClient.removeStateListener(serviceStateListener)
        // shutdown 而非 shutdownNow：不打断正在执行的 su 任务；refreshState 已对关闭状态做保护
        bgRefreshExecutor.shutdown()
        KeystoreWorker.detach(keystoreListener)
        if (ProximityService.onStateChanged === serviceStateListener) {
            ProximityService.onStateChanged = null
        }
        if (SynoNotificationService.onStatusChanged === serviceStateListener) {
            SynoNotificationService.onStatusChanged = null
        }
        super.onDestroy()
    }

    private fun scheduleRefresh(delayMs: Long) {
        uiHandler.postDelayed({
            if (!isDestroyed && !isFinishing) {
                refreshState(includeKeystore = false)
            }
        }, delayMs)
    }

    private fun applyKeystoreSnapshot(snap: KeystoreSnapshot, event: KeystoreEvent?) {
        if (pendingFocusClipboardSync && snap.paired && hasWindowFocus()) {
            pendingFocusClipboardSync = false
            if (autoClipboardSync) triggerClipboardSync(pushFromPhone = true, silent = true)
        }
        val resolvedIp = KeyVault.resolvePcIp(this)
        val clipStatus = snap.clipboardStatusText ?: ProximityService.lastClipboardStatus
        val clipPreview = snap.clipboardPreview ?: ProximityService.lastClipboardPreview
        uiStore.home.updateIfChanged {
            it.copy(
                paired = snap.paired,
                lastPcIp = resolvedIp,
                remoteBusy = snap.remoteBusy,
                remoteStatusText = snap.remoteStatusText,
                clipboardStatusText = clipStatus,
                clipboardPreview = clipPreview,
            )
        }
        uiStore.interconnect.updateIfChanged {
            it.copy(
                lastPcIp = resolvedIp,
                interconnectBusy = snap.interconnectBusy,
                interconnectStatusText = snap.interconnectStatusText,
                interconnectProgress = snap.interconnectProgress,
                interconnectProgressText = snap.interconnectProgressText,
            )
        }
        uiStore.pair.updateIfChanged {
            it.copy(
                paired = snap.paired,
                securityLevel = snap.securityLevel,
                v2KeyExists = snap.v2KeyExists,
                v2SecurityLevel = snap.v2SecurityLevel,
                v2PublicKeyCode = snap.v2PublicKeyCode,
                v2Generating = snap.v2Generating,
            )
        }
        uiStore.settings.updateIfChanged {
            it.copy(
                lastPcIp = resolvedIp,
                autoClipboardSync = autoClipboardSync,
                updateBusy = snap.updateBusy,
                updateStatusText = snap.updateStatusText,
                updateProgress = snap.updateProgress,
            )
        }
        uiStore.chrome.updateIfChanged { cur ->
            val base = cur.copy(
                paired = snap.paired,
                lastPcIp = resolvedIp,
                availableUpdate = snap.availableUpdate,
                updateBusy = snap.updateBusy,
                updateStatusText = snap.updateStatusText,
                updateProgress = snap.updateProgress,
            )
            when (event) {
                is KeystoreEvent.ErrorDialog -> base.copy(
                    errorDialogTitle = event.title,
                    errorDialogMsg = event.msg,
                )
                else -> base
            }
        }
        if (event is KeystoreEvent.ToastMessage) {
            toast(event.msg)
        }
    }

    private fun refreshState(includeKeystore: Boolean = true) {
        // Activity 销毁后执行器已关闭，迟到的回调（root 检测、AuthKey 保存、投屏状态）再调用会抛
        // RejectedExecutionException 直接崩溃
        if (isDestroyed || bgRefreshExecutor.isShutdown) return
        val appCtx = applicationContext
        try {
            bgRefreshExecutor.execute { refreshStateOnWorker(appCtx) }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            return
        }
        if (includeKeystore) {
            KeystoreWorker.refresh(this)
        }
    }

    private fun refreshStateOnWorker(appCtx: Context) {
        run {
            val pm = appCtx.getSystemService(PowerManager::class.java)
            val btOn = try {
                (appCtx.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter?.isEnabled == true
            } catch (_: SecurityException) {
                false
            } catch (_: Exception) {
                false
            }
            val blePerm = ProximityService.hasRequiredBtPermissions(appCtx)
            val notifyPerm = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                appCtx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
            } else true
            val batteryIgnored = pm?.isIgnoringBatteryOptimizations(appCtx.packageName) == true
            val savedPcs = KeyVault.listSavedPcs(appCtx)
            val activePcIdB64 = KeyVault.pcId(appCtx)?.let {
                android.util.Base64.encodeToString(it, android.util.Base64.NO_WRAP)
            }
            val resolvedIp = KeyVault.resolvePcIp(appCtx)
            val notifMirrorOn = appCtx.notificationMirrorEnabled
            val notifGranted = SynoNotificationService.isListenerPermissionGranted(appCtx)
            val notifConnected = SynoNotificationService.isConnected
            if (notifMirrorOn && notifGranted && !notifConnected) {
                SynoNotificationService.requestRebindIfEnabled(appCtx)
            }
            val notifStatus = SynoNotificationService.lastPushSummary

            val lastChallenge = ProximityService.challengeHistory.summary { timeFormat.format(Date(it)) }

            // 只在后台线程探测系统状态；合并到 UI 状态必须在主线程基于「当时最新」的分片状态进行，
            // 否则后台线程拿旧快照 copy 出来的整份状态会回滚主线程期间的修改（rootBusy、错误对话框、
            // 取消配对对话框、notifTestBusy、更新的 Keystore 快照等）。
            uiHandler.post {
                if (!isDestroyed && !isFinishing) {
                    val snap = KeystoreWorker.snapshot
                    val rootAvail = RootHelper.lastKnownRootAvailable()
                    val clipStatus = snap.clipboardStatusText ?: ProximityService.lastClipboardStatus
                    val clipPreview = snap.clipboardPreview ?: ProximityService.lastClipboardPreview
                    uiStore.chrome.updateIfChanged { cur ->
                        cur.copy(
                            themeMode = themeMode,
                            availableUpdate = snap.availableUpdate,
                            paired = snap.paired,
                            lastPcIp = resolvedIp,
                            savedPcs = savedPcs,
                        )
                    }
                    uiStore.home.updateIfChanged { cur ->
                        cur.copy(
                            paired = snap.paired,
                            batteryIgnored = batteryIgnored,
                            btOn = btOn,
                            blePermGranted = blePerm,
                            serviceRunning = ProximityService.isRunning,
                            advertising = ProximityService.isAdvertising,
                            p2pListening = ProximityService.isP2pListening,
                            lastChallengeText = lastChallenge,
                            lastError = ProximityService.lastError,
                            lastPcIp = resolvedIp,
                            remoteBusy = snap.remoteBusy,
                            remoteStatusText = snap.remoteStatusText,
                            clipboardStatusText = clipStatus,
                            clipboardPreview = clipPreview,
                            ringing = ProximityService.isRinging,
                            activeSuggestedPc = savedPcs.firstOrNull {
                                it.pcIdB64 == activePcIdB64 && !it.unboundByPc && !it.suggestedModel.isNullOrBlank()
                            },
                        )
                    }
                    uiStore.interconnect.updateIfChanged { cur ->
                        cur.copy(
                            mirroringActive = RootMirrorClient.isMirroring,
                            interconnectBusy = snap.interconnectBusy,
                            interconnectProgress = snap.interconnectProgress,
                            interconnectProgressText = snap.interconnectProgressText,
                            interconnectStatusText = snap.interconnectStatusText,
                            notificationMirrorEnabled = notifMirrorOn,
                            notifListenerGranted = notifGranted,
                            notifListenerConnected = notifConnected,
                            lastPcIp = resolvedIp,
                            batteryIgnored = batteryIgnored,
                            notifLastStatus = notifStatus,
                            savedPcs = savedPcs,
                            activePcIdB64 = activePcIdB64,
                        )
                    }
                    uiStore.pair.updateIfChanged { cur ->
                        cur.copy(
                            paired = snap.paired,
                            securityLevel = snap.securityLevel,
                            v2KeyExists = snap.v2KeyExists,
                            v2SecurityLevel = snap.v2SecurityLevel,
                            v2PublicKeyCode = snap.v2PublicKeyCode,
                            v2Generating = snap.v2Generating,
                            savedPcs = savedPcs,
                            activePcIdB64 = activePcIdB64,
                        )
                    }
                    uiStore.settings.updateIfChanged { cur ->
                        cur.copy(
                            themeMode = themeMode,
                            requireUnlocked = requireUnlocked,
                            autoStartOnBoot = autoStartOnBoot,
                            p2pEnabled = p2pEnabled,
                            lowBatteryGuardEnabled = lowBatteryGuardEnabled,
                            lowBatteryThreshold = lowBatteryThreshold,
                            batteryPercent = ProximityService.currentBatteryPercent,
                            lowBatteryLockPaused = ProximityService.lowBatteryLockPaused,
                            autoClipboardSync = autoClipboardSync,
                            bgClipboardAutoRelay = bgClipboardAutoRelay,
                            blePermGranted = blePerm,
                            notifyPermGranted = notifyPerm,
                            batteryIgnored = batteryIgnored,
                            rootAvailable = rootAvail,
                            rootSilentUpdate = rootSilentUpdate,
                            lastPcIp = resolvedIp,
                            updateBusy = snap.updateBusy,
                            updateStatusText = snap.updateStatusText,
                            updateProgress = snap.updateProgress,
                        )
                    }
                }
            }
        }
    }

    private fun syncBatteryGuard() {
        if (ProximityService.isRunning) {
            try {
                startService(
                    Intent(this, ProximityService::class.java)
                        .setAction(ProximityService.ACTION_SYNC_BATTERY_GUARD)
                )
            } catch (_: Exception) {
            }
        }
    }

    private fun exportV2PublicKey() {
        KeystoreWorker.exportV2PublicKey(this)
    }

    private fun copyV2PublicKey(code: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        if (cm == null) {
            toast("无法访问剪贴板")
            return
        }
        cm.setPrimaryClip(ClipData.newPlainText("btp2pub", code))
        toast("已复制公钥串到剪贴板")
    }

    private fun readClipboardText(showEmptyToast: Boolean = true): String? {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        val t = cm?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()
        if (t.isNullOrBlank() && showEmptyToast) toast("剪贴板是空的")
        return t
    }

    /** 配对成功后清除剪贴板里的 btp1: 配对串（含 32 字节明文 HMAC 密钥），避免被同步、预览或被其它应用读取。 */
    private fun clearPairingSecretFromClipboard() {
        try {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
            val t = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()
            if (t != null && BtpProtocol.isPairingSecretText(t)) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    cm.clearPrimaryClip()
                } else {
                    cm.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun pairFromText(text: String): Boolean {
        val p = BtpProtocol.parsePairing(text)
        return if (p == null) {
            uiStore.chrome.updateIfChanged {
                it.copy(
                    errorDialogTitle = "配对码无效",
                    errorDialogMsg = BtpProtocol.explain(text) ?: "未知原因"
                )
            }
            false
        } else {
            KeystoreWorker.pair(this, p)
            clearPairingSecretFromClipboard()
            true
        }
    }

    private fun collectMissingFeaturePermissions(): List<String> {
        val list = mutableListOf<String>()
        if (with(KeyVault) { autoSyncScreenshots }) {
            val mediaPerm = if (Build.VERSION.SDK_INT >= 33) {
                Manifest.permission.READ_MEDIA_IMAGES
            } else {
                Manifest.permission.READ_EXTERNAL_STORAGE
            }
            if (checkSelfPermission(mediaPerm) != PackageManager.PERMISSION_GRANTED) {
                list.add(mediaPerm)
            }
        }
        if (with(KeyVault) { callDuckingEnabled } &&
            checkSelfPermission(Manifest.permission.READ_PHONE_STATE) != PackageManager.PERMISSION_GRANTED
        ) {
            list.add(Manifest.permission.READ_PHONE_STATE)
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q &&
            checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED
        ) {
            list.add(Manifest.permission.WRITE_EXTERNAL_STORAGE)
        }
        return list
    }

    private fun requestEnabledFeaturePermissionsIfMissing() {
        val missing = collectMissingFeaturePermissions()
        if (missing.isNotEmpty()) {
            requestPermissions(missing.toTypedArray(), REQ_PERMISSIONS)
        }
    }

    private fun requestCorePermissions() {
        val perms = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            perms.add(Manifest.permission.BLUETOOTH_ADVERTISE)
            perms.add(Manifest.permission.BLUETOOTH_CONNECT)
            perms.add(Manifest.permission.BLUETOOTH_SCAN)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        perms.addAll(collectMissingFeaturePermissions())
        if (perms.isNotEmpty()) {
            requestPermissions(perms.distinct().toTypedArray(), REQ_PERMISSIONS)
        }
    }

    private fun requestBatteryWhitelist() {
        try {
            startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
        } catch (_: Exception) {
            openAppDetails()
        }
    }

    private fun openAppDetails() {
        try {
            startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
        } catch (_: ActivityNotFoundException) {
            toast("无法打开系统应用详情页")
        } catch (_: Exception) {
            toast("无法打开系统应用详情页")
        }
    }

    private fun openXiaomiAutostart() {
        try {
            startActivity(
                Intent().setComponent(
                    ComponentName(
                        "com.miui.securitycenter",
                        "com.miui.permcenter.autostart.AutoStartManagementActivity"
                    )
                )
            )
        } catch (_: Exception) {
            openAppDetails()
        }
    }

    private fun startQrScan() {
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
            return
        }
        IntentIntegrator(this).apply {
            setDesiredBarcodeFormats(IntentIntegrator.QR_CODE)
            setPrompt("对准电脑终端中的 SynoConnect 二维码")
            setBeepEnabled(false)
            setOrientationLocked(true)
            addExtra(Intents.Scan.SCAN_TYPE, Intents.Scan.MIXED_SCAN)
            initiateScan()
        }
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<String>, grantResults: IntArray) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_CAMERA && grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
            startQrScan()
        } else if (requestCode == REQ_CAMERA) {
            toast("需要相机权限才能扫码配对")
        }
        refreshState()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        val result = IntentIntegrator.parseActivityResult(requestCode, resultCode, data)
        if (result != null) {
            val content = result.contents
            if (content.isNullOrBlank()) {
                toast("已取消扫码")
                return
            }
            if (content.startsWith("SCW1:")) joinDirect(content) else pairFromText(content)
            return
        }
        super.onActivityResult(requestCode, resultCode, data)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val action = intent?.action ?: return
        if (action == ProximityService.ACTION_OPEN_DOWNLOADS_DIR) {
            val savedName = intent.getStringExtra(ProximityService.EXTRA_SAVED_FILE_NAME)
            intent.action = null
            openSynoDownloadsFolder(savedName)
            return
        }
        handleIncomingShareIntent(intent)
    }

    private fun openSynoDownloadsFolder(savedName: String?) {
        for (candidate in DownloadsNavigator.buildOpenDownloadsIntents()) {
            try {
                startActivity(candidate)
                return
            } catch (_: Exception) {
            }
        }
        toast("文件已保存在 Download/SynoConnect${savedName?.let { "：$it" } ?: ""}")
    }

    private fun handleIncomingShareIntent(intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_SEND_MULTIPLE) {
            val streamUris: List<Uri> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java).orEmpty()
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM).orEmpty()
            }
            if (streamUris.isEmpty()) return
            val label = if (streamUris.size == 1) {
                queryUriDisplayName(streamUris[0]) ?: "已分享的文件"
            } else {
                "已选择 ${streamUris.size} 个文件"
            }
            uiStore.chrome.updateIfChanged {
                it.copy(
                    pendingShare = PendingSharePayload(
                        uris = streamUris,
                        text = null,
                        displayLabel = label,
                    )
                )
            }
            return
        }

        if (action != Intent.ACTION_SEND) return
        val streamUri: Uri? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(Intent.EXTRA_STREAM)
        }
        val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()?.takeIf { it.isNotEmpty() }
        if (streamUri == null && sharedText == null) return

        val label = if (streamUri != null) {
            queryUriDisplayName(streamUri) ?: "已分享的文件"
        } else {
            sharedText!!.replace('\n', ' ').take(80)
        }

        uiStore.chrome.updateIfChanged {
            it.copy(
                pendingShare = PendingSharePayload(
                    uris = listOfNotNull(streamUri),
                    text = sharedText,
                    displayLabel = label,
                )
            )
        }
    }

    private fun queryUriDisplayName(uri: Uri): String? {
        var name: String? = null
        try {
            contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) name = c.getString(0)
            }
        } catch (_: Exception) {
        }
        return name ?: uri.lastPathSegment
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()
}

private enum class AppTab(val label: String, val icon: ImageVector) {
    Home("总览", Icons.Rounded.SpaceDashboard),
    Interconnect("互联", Icons.Rounded.Devices),
    Pair("配对", Icons.Rounded.QrCodeScanner),
    Settings("设置", Icons.Rounded.Tune),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun BtProximityApp(
    store: AppUiStore,
    onRefresh: () -> Unit,
    onToggleService: () -> Unit,
    onScanQr: () -> Unit,
    onPasteFromClipboard: () -> String?,
    onManualPair: (String) -> Boolean,
    onExportV2PublicKey: () -> Unit,
    onCopyV2PublicKey: (String) -> Unit,
    onRequestUnpair: () -> Unit,
    onConfirmUnpair: () -> Unit,
    onRemoteCommand: (RemoteCommand) -> Unit,
    onSyncClipboard: (Boolean) -> Unit,
    onSavePcIp: (String) -> Unit,
    onDismissUnpair: () -> Unit,
    onToggleRequireUnlocked: (Boolean) -> Unit,
    onToggleAutoStart: (Boolean) -> Unit,
    onToggleP2pEnabled: (Boolean) -> Unit,
    onToggleLowBatteryGuard: (Boolean) -> Unit,
    onChangeLowBatteryThreshold: (Int) -> Unit,
    onToggleAutoClipboardSync: (Boolean) -> Unit,
    onToggleBgClipboardAutoRelay: (Boolean) -> Unit,
    onChangeThemeMode: (String) -> Unit,
    onRequestPermissions: () -> Unit,
    onRequestBatteryWhitelist: () -> Unit,
    onOpenAppDetails: () -> Unit,
    onOpenXiaomiAutostart: () -> Unit,
    onSendFileToPc: () -> Unit,
    onShareFileToChosenPc: () -> Unit,
    onConfirmPickDeviceForFile: (KeyVault.SavedPcProfile?) -> Unit,
    onDismissPickDeviceForFile: () -> Unit,
    onConfirmPendingShare: (PendingSharePayload, KeyVault.SavedPcProfile?, Boolean) -> Unit,
    onDismissPendingShare: () -> Unit,
    onSendUrlToPc: (String) -> Unit,
    onMediaControl: (Byte) -> Unit,
    onToggleNotifMirror: (Boolean) -> Unit,
    onOpenNotifListenerSettings: () -> Unit,
    onSendTestNotification: () -> Unit,
    onRebindNotifListener: () -> Unit,
    onSavePcProfile: (String) -> Unit,
    onSwitchPcProfile: (KeyVault.SavedPcProfile) -> Unit,
    onRenamePcProfile: (KeyVault.SavedPcProfile, String) -> Unit,
    onRejectSuggestedModel: (KeyVault.SavedPcProfile) -> Unit,
    onUnbindPcProfile: (KeyVault.SavedPcProfile) -> Unit,
    onShowOnboarding: () -> Unit,
    onDismissOnboarding: () -> Unit,
    onToggleMirror: () -> Unit,
    onCheckAppUpdate: () -> Unit,
    onInstallAppUpdate: (InterconnectClient.AppUpdateCheckResult) -> Unit,
    onDismissAppUpdate: () -> Unit,
    onToggleRootSilentUpdate: (Boolean) -> Unit,
    onRecheckRoot: () -> Unit,
    onRootGrantKeepAlive: () -> Unit,
    onRootGrantClipboard: () -> Unit,
    onDismissErrorDialog: () -> Unit,
) {
    val pagerState = rememberPagerState(initialPage = AppTab.Home.ordinal) { AppTab.entries.size }
    val currentTab by remember { derivedStateOf { AppTab.entries[pagerState.targetPage] } }
    val scope = rememberCoroutineScope()
    val selectTab: (AppTab) -> Unit = { tab ->
        scope.launch {
            pagerState.animateScrollToPage(
                page = tab.ordinal,
                animationSpec = spring(
                    dampingRatio = 0.9f,
                    stiffness = Spring.StiffnessMedium
                )
            )
        }
    }

    val ctx = LocalContext.current
    val uiPrefs = remember(ctx) { ctx.getSharedPreferences("ui_prefs", 0) }
    var dockTabOrder by remember {
        val saved = uiPrefs.getString("tab_order", null)?.split(",")?.mapNotNull { name ->
            AppTab.entries.firstOrNull { it.name == name }
        }.orEmpty()
        val full = (saved + AppTab.entries).distinct()
        mutableStateOf(full)
    }
    var dockHiddenTabs by remember {
        val hidden = uiPrefs.getStringSet("hidden_tabs", emptySet()).orEmpty()
            .mapNotNull { name -> AppTab.entries.firstOrNull { it.name == name } }
            .filter { it != AppTab.Home && it != AppTab.Settings }
            .toSet()
        mutableStateOf(hidden)
    }
    val visibleDockTabs by remember(dockTabOrder, dockHiddenTabs) {
        derivedStateOf {
            dockTabOrder.filter { it == AppTab.Home || it == AppTab.Settings || it !in dockHiddenTabs }
        }
    }
    fun persistDockPrefs(order: List<AppTab>, hidden: Set<AppTab>) {
        uiPrefs.edit()
            .putString("tab_order", order.joinToString(",") { it.name })
            .putStringSet("hidden_tabs", hidden.map { it.name }.toSet())
            .apply()
    }
    var incomingShareOffer by remember { mutableStateOf(SynoShareManager.pendingOffer) }
    DisposableEffect(Unit) {
        SynoShareManager.onIncomingOfferChanged = { offer ->
            android.os.Handler(android.os.Looper.getMainLooper()).post {
                incomingShareOffer = offer
            }
        }
        onDispose { SynoShareManager.onIncomingOfferChanged = null }
    }
    var activePageGuide by rememberSaveable { mutableStateOf<AppTab?>(null) }
    var showCompleteGuide by rememberSaveable { mutableStateOf(false) }
    val showOnboarding = store.chrome.value.showOnboarding
    LaunchedEffect(currentTab, showOnboarding, showCompleteGuide, pagerState.isScrollInProgress) {
        if (pagerState.isScrollInProgress) return@LaunchedEffect
        if (activePageGuide != currentTab) activePageGuide = null
        if (!showOnboarding && !showCompleteGuide && activePageGuide == null &&
            !KeyVault.isPageGuideSeen(ctx, currentTab.name)
        ) {
            activePageGuide = currentTab
        }
    }

    if (!showOnboarding) {

        if (showCompleteGuide) {
            FeatureGuideDialog(
                title = "完整功能教程",
                topics = AppTab.entries.flatMap { pageGuideTopics.getValue(it.name) },
                onClose = { showCompleteGuide = false },
            )
        }
    }

    ChromeDialogsHost(
        chromeState = store.chrome,
        homeState = store.home,
        onDismissErrorDialog = onDismissErrorDialog,
        onInstallAppUpdate = onInstallAppUpdate,
        onDismissAppUpdate = onDismissAppUpdate,
        onConfirmUnpair = onConfirmUnpair,
        onDismissUnpair = onDismissUnpair,
        onConfirmPendingShare = onConfirmPendingShare,
        onDismissPendingShare = onDismissPendingShare,
        onConfirmPickDeviceForFile = onConfirmPickDeviceForFile,
        onDismissPickDeviceForFile = onDismissPickDeviceForFile,
        onDismissOnboarding = onDismissOnboarding,
        onRequestPermissions = onRequestPermissions,
        onRequestBatteryWhitelist = onRequestBatteryWhitelist,
        onScanQr = onScanQr,
        onToggleService = onToggleService,
    )
    val tourTab = activePageGuide?.takeIf { !showOnboarding && it == currentTab }
    val tour = remember(tourTab) { GuideLayout() }
    Box(modifier = Modifier.fillMaxSize()) {
        Scaffold(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLowest,
            topBar = {
                TopAppBar(
                    title = {
                        Crossfade(
                            targetState = currentTab,
                            animationSpec = tween(180),
                            label = "topBarTitle"
                        ) { tab ->
                            Text(
                                text = when (tab) {
                                    AppTab.Home -> "SynoConnect"
                                    AppTab.Interconnect -> "设备互联"
                                    AppTab.Pair -> "配对电脑"
                                    AppTab.Settings -> "保活与设置"
                                },
                                maxLines = 1, overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis, fontWeight = FontWeight.SemiBold
                            )
                        }
                    },
                    actions = {
                        TextButton(onClick = { activePageGuide = currentTab }) {
                            Icon(Icons.Rounded.School, contentDescription = "查看本页教程", modifier = Modifier.size(19.dp))
                            Text(" 教程")
                        }
                        if (currentTab == AppTab.Home) {
                            IconButton(onClick = onRefresh) {
                                Icon(Icons.Rounded.Refresh, contentDescription = "刷新状态")
                            }
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.surfaceContainerLowest,
                        scrolledContainerColor = MaterialTheme.colorScheme.surfaceContainer
                    )
                )
            }
        ) { innerPadding ->
            val layoutDir = LocalLayoutDirection.current
            HorizontalPager(
                state = pagerState,
                beyondViewportPageCount = 1,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(
                        top = innerPadding.calculateTopPadding(),
                        start = innerPadding.calculateStartPadding(layoutDir),
                        end = innerPadding.calculateEndPadding(layoutDir),
                    )
                    .imePadding()
            ) { page ->
                val tab = AppTab.entries[page]
                val pageScroll = rememberScrollState()
                val guiding = tab == tourTab
                var previousScroll by rememberSaveable { mutableIntStateOf(-1) }
                LaunchedEffect(guiding) {
                    if (guiding && previousScroll < 0) previousScroll = pageScroll.value
                    if (!guiding && previousScroll >= 0) {
                        pageScroll.scrollTo(previousScroll)
                        previousScroll = -1
                    }
                }
                val top = with(LocalDensity.current) { innerPadding.calculateTopPadding().toPx() }
                CompositionLocalProvider(LocalGuidePage provides if (guiding) GuidePage(tour, pageScroll, top) else null) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(pageScroll)
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {

                    when (tab) {
                        AppTab.Home -> HomeScreen(
                            stateHolder = store.home,
                            onToggleService = onToggleService,
                            onRemoteCommand = onRemoteCommand,
                            onSyncClipboard = onSyncClipboard,
                            onSavePcIp = onSavePcIp,
                            onRenamePcProfile = onRenamePcProfile,
                            onRejectSuggestedModel = onRejectSuggestedModel,
                            onGoPair = { selectTab(AppTab.Pair) },
                            onGoSettings = { selectTab(AppTab.Settings) },
                        )
                        AppTab.Interconnect -> InterconnectScreen(
                            stateHolder = store.interconnect,
                            onSendFileToPc = onSendFileToPc,
                            onShareFileToChosenPc = onShareFileToChosenPc,
                            onSendUrlToPc = onSendUrlToPc,
                            onMediaControl = onMediaControl,
                            onToggleNotifMirror = onToggleNotifMirror,
                            onOpenNotifListenerSettings = onOpenNotifListenerSettings,
                            onSendTestNotification = onSendTestNotification,
                            onRebindNotifListener = onRebindNotifListener,
                            onToggleMirror = onToggleMirror,
                            onScanDirectQr = onScanQr,
                        )
                        AppTab.Pair -> PairScreen(
                            stateHolder = store.pair,
                            onScanQr = onScanQr,
                            onPasteFromClipboard = onPasteFromClipboard,
                            onManualPair = onManualPair,
                            onExportV2PublicKey = onExportV2PublicKey,
                            onCopyV2PublicKey = onCopyV2PublicKey,
                            onRequestUnpair = onRequestUnpair,
                            onSavePcProfile = onSavePcProfile,
                            onSwitchPcProfile = onSwitchPcProfile,
                            onRenamePcProfile = onRenamePcProfile,
                            onRejectSuggestedModel = onRejectSuggestedModel,
                            onUnbindPcProfile = onUnbindPcProfile,
                        )
                        AppTab.Settings -> SettingsScreen(
                            stateHolder = store.settings,
                            onToggleRequireUnlocked = onToggleRequireUnlocked,
                            onToggleAutoStart = onToggleAutoStart,
                            onToggleP2pEnabled = onToggleP2pEnabled,
                            onToggleLowBatteryGuard = onToggleLowBatteryGuard,
                            onChangeLowBatteryThreshold = onChangeLowBatteryThreshold,
                            onToggleAutoClipboardSync = onToggleAutoClipboardSync,
                            onToggleBgClipboardAutoRelay = onToggleBgClipboardAutoRelay,
                            onChangeThemeMode = onChangeThemeMode,
                            onRequestPermissions = onRequestPermissions,
                            onRequestBatteryWhitelist = onRequestBatteryWhitelist,
                            onOpenAppDetails = onOpenAppDetails,
                            onOpenXiaomiAutostart = onOpenXiaomiAutostart,
                            onCheckAppUpdate = onCheckAppUpdate,
                            onToggleRootSilentUpdate = onToggleRootSilentUpdate,
                            onRecheckRoot = onRecheckRoot,
                            onRootGrantKeepAlive = onRootGrantKeepAlive,
                            onRootGrantClipboard = onRootGrantClipboard,
                            onShowOnboarding = onShowOnboarding,
                            onShowCompleteGuide = { showCompleteGuide = true },
                            dockTabOrder = dockTabOrder,
                            dockHiddenTabs = dockHiddenTabs,
                            onUpdateDockPrefs = { order, hidden ->
                                dockTabOrder = order
                                dockHiddenTabs = hidden
                                persistDockPrefs(order, hidden)
                            },
                        )
                    }
                    Spacer(modifier = Modifier.navigationBarsPadding().height(if (guiding) androidx.compose.ui.platform.LocalConfiguration.current.screenHeightDp.dp else 104.dp))
                } }
            }
        }

        if (tourTab == null) FloatingDockBar(
            tabs = visibleDockTabs,
            currentTab = currentTab,
            onSelect = selectTab,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .navigationBarsPadding()
                .padding(horizontal = 24.dp, vertical = 14.dp)
        )
        incomingShareOffer?.let { offer ->
            val sizeText = if (offer.fileSize >= 1024 * 1024) {
                "%.2f MB".format(offer.fileSize / (1024.0 * 1024.0))
            } else {
                "%.1f KB".format(maxOf(1L, offer.fileSize) / 1024.0)
            }
            AlertDialog(
                onDismissRequest = { SynoShareManager.respondToOffer(offer.id, false) },
                title = { Text("Syno互传 · 接收文件") },
                text = { Text("来自「${offer.senderName}」(${offer.senderPlatform} · ${offer.remoteIp})\n文件：${offer.fileName}\n大小：$sizeText\n\n是否接收并保存到 Downloads/SynoConnect？") },
                confirmButton = {
                    Button(onClick = { SynoShareManager.respondToOffer(offer.id, true) }) { Text("接收") }
                },
                dismissButton = {
                    TextButton(onClick = { SynoShareManager.respondToOffer(offer.id, false) }) { Text("拒绝") }
                }
            )
        }
        if (tourTab != null) {
            GuideSpotlight(tour, pageGuideTopics.getValue(tourTab.name).filterNot { it.anchor == "desktop" }) {
                KeyVault.markPageGuideSeen(ctx, tourTab.name)
                activePageGuide = null
            }
        }
    }
}

@Composable
private fun FloatingDockBar(
    tabs: List<AppTab>,
    currentTab: AppTab,
    onSelect: (AppTab) -> Unit,
    modifier: Modifier = Modifier,
) {
    val count = tabs.size.coerceAtLeast(1)
    val currentIndex = tabs.indexOf(currentTab).let { if (it >= 0) it else 0 }
    val haptics = LocalHapticFeedback.current
    val density = LocalDensity.current
    val currentOnSelect by rememberUpdatedState(onSelect)

    var isPressed by remember { mutableStateOf(false) }
    var dragFraction by remember { mutableStateOf<Float?>(null) }
    var lastHapticIdx by remember { mutableStateOf(currentIndex) }

    val targetFraction = dragFraction ?: currentIndex.toFloat()
    val animatedFractionState = animateFloatAsState(
        targetValue = targetFraction,
        animationSpec = if (dragFraction != null) {
            spring(dampingRatio = Spring.DampingRatioNoBouncy, stiffness = 2400f)
        } else {
            spring(dampingRatio = 0.72f, stiffness = Spring.StiffnessMediumLow)
        },
        label = "dockPillFrac"
    )
    val dockScaleState = animateFloatAsState(
        targetValue = if (isPressed) 1.035f else 1f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
        label = "dockScaleWhole"
    )
    val pillScaleYState = animateFloatAsState(
        targetValue = if (isPressed) 1.12f else 1f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
        label = "dockPillScaleY"
    )
    val pillScaleXState = animateFloatAsState(
        targetValue = if (isPressed) 1.06f else 1f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
        label = "dockPillScaleX"
    )
    val activeIdx by remember {
        derivedStateOf { animatedFractionState.value.roundToInt().coerceIn(0, count - 1) }
    }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .height(70.dp),
        shape = RoundedCornerShape(35.dp),
        color = MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.96f),
        shadowElevation = 6.dp,
        tonalElevation = 4.dp,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.75f)),
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 6.dp, vertical = 6.dp)
                .pointerInput(count, tabs) {
                    awaitEachGesture {
                        val widthPx = size.width.toFloat().coerceAtLeast(1f)
                        val segWidth = widthPx / count
                        val down = awaitFirstDown(requireUnconsumed = false)
                        isPressed = true
                        val startFrac = ((down.position.x / segWidth) - 0.5f).coerceIn(0f, (count - 1).toFloat())
                        var currentIdx = startFrac.roundToInt().coerceIn(0, count - 1)
                        lastHapticIdx = currentIdx
                        dragFraction = startFrac
                        haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)

                        try {
                            while (true) {
                                val event = awaitPointerEvent()
                                val change = event.changes.firstOrNull { it.id == down.id } ?: break
                                if (!change.pressed) {
                                    change.consume()
                                    break
                                }
                                change.consume()
                                val f = ((change.position.x / segWidth) - 0.5f).coerceIn(0f, (count - 1).toFloat())
                                dragFraction = f
                                val idx = f.roundToInt().coerceIn(0, count - 1)
                                if (idx != lastHapticIdx) {
                                    lastHapticIdx = idx
                                    currentIdx = idx
                                    haptics.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                }
                            }
                        } finally {
                            val finalIdx = (dragFraction ?: currentIdx.toFloat()).roundToInt().coerceIn(0, count - 1)
                            isPressed = false
                            dragFraction = null
                            currentOnSelect(tabs[finalIdx])
                        }
                    }
                }
        ) {
            val segDp = maxWidth / count
            val segPx = with(density) { segDp.toPx() }
            val pillColor by animateColorAsState(
                targetValue = if (isPressed) {
                    MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.95f)
                } else {
                    MaterialTheme.colorScheme.primaryContainer
                },
                animationSpec = tween(160),
                label = "pillColor"
            )

            // 连续滑动的选中态胶囊背景（纯 GPU graphicsLayer 位移，零重组/零布局重算）
            Box(
                modifier = Modifier
                    .width(segDp)
                    .fillMaxHeight()
                    .graphicsLayer {
                        translationX = segPx * animatedFractionState.value
                        scaleX = pillScaleXState.value
                        scaleY = pillScaleYState.value
                    }
                    .clip(RoundedCornerShape(29.dp))
                    .background(pillColor)
            )

            // 图标与标签：仅在 graphicsLayer 内读取动画进度，零帧间重组
            Row(
                modifier = Modifier.fillMaxSize(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                tabs.forEachIndexed { idx, tab ->
                    val selected = activeIdx == idx
                    val fgColor by animateColorAsState(
                        targetValue = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                        animationSpec = tween(140),
                        label = "dockFg"
                    )
                    Box(
                        modifier = Modifier.weight(1f).fillMaxHeight(),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.Center,
                            modifier = Modifier.graphicsLayer {
                                val dist = abs(animatedFractionState.value - idx).coerceIn(0f, 1f)
                                val closeness = 1f - dist
                                translationY = with(density) { (-1.5f * closeness).dp.toPx() }
                            }
                        ) {
                            Icon(
                                imageVector = tab.icon,
                                contentDescription = tab.label,
                                tint = fgColor,
                                modifier = Modifier
                                    .size(23.dp)
                                    .graphicsLayer {
                                        val dist = abs(animatedFractionState.value - idx).coerceIn(0f, 1f)
                                        val closeness = 1f - dist
                                        val s = (0.94f + 0.16f * closeness) * (if (isPressed && dist < 0.45f) 1.12f else 1f)
                                        scaleX = s
                                        scaleY = s
                                    }
                            )
                            Spacer(Modifier.height(2.dp))
                            Text(
                                text = tab.label,
                                fontSize = 11.sp,
                                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                                color = fgColor
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ChromeDialogsHost(
    chromeState: State<ChromeUiState>,
    homeState: State<HomeUiState>,
    onDismissErrorDialog: () -> Unit,
    onInstallAppUpdate: (InterconnectClient.AppUpdateCheckResult) -> Unit,
    onDismissAppUpdate: () -> Unit,
    onConfirmUnpair: () -> Unit,
    onDismissUnpair: () -> Unit,
    onConfirmPendingShare: (PendingSharePayload, KeyVault.SavedPcProfile?, Boolean) -> Unit,
    onDismissPendingShare: () -> Unit,
    onConfirmPickDeviceForFile: (KeyVault.SavedPcProfile?) -> Unit,
    onDismissPickDeviceForFile: () -> Unit,
    onDismissOnboarding: () -> Unit,
    onRequestPermissions: () -> Unit,
    onRequestBatteryWhitelist: () -> Unit,
    onScanQr: () -> Unit,
    onToggleService: () -> Unit,
) {
    val state = chromeState.value
    if (state.errorDialogMsg != null) {
        AlertDialog(
            onDismissRequest = onDismissErrorDialog,
            icon = { Icon(Icons.Rounded.ErrorOutline, contentDescription = null) },
            title = { Text(state.errorDialogTitle ?: "提示") },
            text = { Text(state.errorDialogMsg!!) },
            confirmButton = {
                TextButton(onClick = onDismissErrorDialog) { Text("知道了") }
            }
        )
    }

    if (state.availableUpdate != null) {
        val up = state.availableUpdate!!
        val url = up.downloadUrl?.trim()?.takeIf { it.isNotEmpty() }
        val onlineSource = when {
            url == null -> null
            url.contains("gitee.com", ignoreCase = true) -> "Gitee"
            else -> "GitHub"
        }
        val sizeNote = if (up.fileSize > 0L) "（大小 ${"%.1f".format(up.fileSize / 1024.0 / 1024.0)} MB）" else ""
        AlertDialog(
            onDismissRequest = onDismissAppUpdate,
            icon = { Icon(Icons.Rounded.SystemUpdate, contentDescription = null) },
            title = { Text("发现新版本 ${up.versionName}" + if (up.versionCode > 0) " (Build ${up.versionCode})" else "") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        if (onlineSource != null) {
                            "已从 $onlineSource 检测到新版安装包$sizeNote，将下载并在校验 SHA-256 与签名后安装。"
                        } else {
                            "已从配对电脑检测到新版安装包$sizeNote，将通过 Wi-Fi Direct / P2P 加密直传并安装。"
                        }
                    )
                    if (state.updateBusy) {
                        val p = state.updateProgress
                        if (p != null) {
                            LinearProgressIndicator(progress = { p }, modifier = Modifier.fillMaxWidth())
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                        if (!state.updateStatusText.isNullOrBlank()) {
                            Text(state.updateStatusText, fontSize = 12.sp, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = { onInstallAppUpdate(up) }, enabled = !state.updateBusy) {
                    Text(
                        when {
                            state.updateBusy -> "正在下载…"
                            onlineSource != null -> "$onlineSource 下载并安装"
                            else -> "P2P 下载并安装"
                        }
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissAppUpdate) { Text("稍后") }
            }
        )
    }

    if (state.showUnpairDialog) {
        AlertDialog(
            onDismissRequest = onDismissUnpair,
            icon = { Icon(Icons.Rounded.LinkOff, contentDescription = null) },
            title = { Text("取消与电脑的配对？") },
            text = { Text("取消后手机将删除 Keystore 中的配对密钥，需重新扫码才能连接电脑。") },
            confirmButton = {
                TextButton(onClick = onConfirmUnpair) {
                    Text("取消配对", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissUnpair) { Text("保留") }
            }
        )
    }

    if (state.pendingShare != null) {
        val payload = state.pendingShare!!
        val hasFiles = payload.uris.isNotEmpty()
        val isUrlText = !hasFiles &&
            payload.text != null &&
            (payload.text.startsWith("http://", ignoreCase = true) || payload.text.startsWith("https://", ignoreCase = true))
        var openAsUrl by remember(payload) { mutableStateOf(isUrlText) }
        ShareTargetPcDialog(
            title = if (hasFiles) "分享文件到电脑" else "分享文本 / 链接到电脑",
            subtitle = payload.displayLabel,
            paired = state.paired,
            currentPcIp = state.lastPcIp,
            savedPcs = state.savedPcs,
            showTextModeChoice = !hasFiles && !payload.text.isNullOrBlank(),
            openAsUrl = openAsUrl,
            onToggleOpenAsUrl = { openAsUrl = it },
            onSelectPc = { profile -> onConfirmPendingShare(payload, profile, openAsUrl) },
            onDismiss = onDismissPendingShare,
        )
    }

    if (state.showPickDeviceForFileDialog) {
        ShareTargetPcDialog(
            title = "选择接收文件的电脑",
            subtitle = "选择目标电脑后将打开系统文件选择器",
            paired = state.paired,
            currentPcIp = state.lastPcIp,
            savedPcs = state.savedPcs,
            showTextModeChoice = false,
            openAsUrl = false,
            onToggleOpenAsUrl = {},
            onSelectPc = { profile -> onConfirmPickDeviceForFile(profile) },
            onDismiss = onDismissPickDeviceForFile,
        )
    }

    if (state.showOnboarding) {
        OnboardingTutorialDialog(
            home = homeState.value,
            onRequestPermissions = onRequestPermissions,
            onRequestBatteryWhitelist = onRequestBatteryWhitelist,
            onScanQr = onScanQr,
            onToggleService = onToggleService,
            onFinish = onDismissOnboarding,
        )
    }
}

private data class OnboardingStep(
    val icon: ImageVector,
    val title: String,
    val body: String,
)

@Composable
private fun OnboardingTutorialDialog(
    home: HomeUiState,
    onRequestPermissions: () -> Unit,
    onRequestBatteryWhitelist: () -> Unit,
    onScanQr: () -> Unit,
    onToggleService: () -> Unit,
    onFinish: () -> Unit,
) {
    val steps = remember {
        listOf(
            OnboardingStep(
                icon = Icons.Rounded.VerifiedUser,
                title = "第 1 步：授予蓝牙与保活权限",
                body = "先授予蓝牙权限，再允许 SynoConnect 在后台运行。电池优化可能让手机息屏后断开；如果系统仍暂停服务，可到「设置」核对自启动和省电选项。",
            ),
            OnboardingStep(
                icon = Icons.Rounded.QrCodeScanner,
                title = "第 2 步：扫码绑定您的电脑",
                body = "在 Windows 的「配对」页显示二维码，再点击下方按钮扫码。随后让两端加入同一局域网；手机未发现电脑时，可在总览填写电脑的 WLAN IPv4。",
            ),
            OnboardingStep(
                icon = Icons.Rounded.BluetoothConnected,
                title = "第 3 步：启动后台近场服务",
                body = "启动服务后，先在电脑用演练模式测试离开检测，再开启自动锁屏。靠近解锁需要额外配置 Windows 解锁组件。其它功能可从各页教程或「关于」里的完整教程查看。",
            ),
        )
    }
    var stepIndex by remember { mutableIntStateOf(0) }

    Dialog(
        onDismissRequest = onFinish,
        properties = DialogProperties(dismissOnClickOutside = false),
    ) {
        Surface(
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            tonalElevation = 6.dp,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        "初次设置引导 · ${stepIndex + 1}/${steps.size}",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    TextButton(onClick = onFinish, contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)) {
                        Text("跳过", fontSize = 13.sp)
                    }
                }

                AnimatedContent(
                    targetState = stepIndex,
                    transitionSpec = {
                        val forward = targetState > initialState
                        val slideIn = slideInHorizontally(tween(240)) { w -> if (forward) w / 3 else -w / 3 } + fadeIn(tween(220))
                        val slideOut = slideOutHorizontally(tween(200)) { w -> if (forward) -w / 3 else w / 3 } + fadeOut(tween(180))
                        slideIn togetherWith slideOut
                    },
                    label = "onboardingStep",
                ) { idx ->
                    val cur = steps[idx]
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(66.dp)
                                .clip(CircleShape)
                                .background(MaterialTheme.colorScheme.primaryContainer),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                cur.icon,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(32.dp),
                            )
                        }

                        Text(
                            cur.title,
                            fontSize = 18.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            cur.body,
                            fontSize = 13.5.sp,
                            lineHeight = 20.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )

                        // 每一步附带实时状态检测与直接可点击的实操按钮
                        when (idx) {
                            0 -> {
                                val permOk = home.blePermGranted
                                val batOk = home.batteryIgnored
                                Text(
                                    "蓝牙权限：${if (permOk) "✓ 已授权" else "待授权"}  ·  电池白名单：${if (batOk) "✓ 已加入" else "待设置"}",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = if (permOk && batOk) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                if (!permOk) {
                                    FilledTonalButton(
                                        onClick = onRequestPermissions,
                                        modifier = Modifier.fillMaxWidth().height(42.dp),
                                        shape = RoundedCornerShape(14.dp),
                                    ) { Text("立即授予蓝牙与通知权限") }
                                }
                                if (!batOk) {
                                    OutlinedButton(
                                        onClick = onRequestBatteryWhitelist,
                                        modifier = Modifier.fillMaxWidth().height(40.dp),
                                        shape = RoundedCornerShape(14.dp),
                                    ) { Text("加入电池优化白名单") }
                                }
                            }
                            1 -> {
                                Text(
                                    if (home.paired) "✓ 已成功绑定电脑，可点击「下一步」" else "当前尚未绑定电脑",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = if (home.paired) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                FilledTonalButton(
                                    onClick = onScanQr,
                                    modifier = Modifier.fillMaxWidth().height(42.dp),
                                    shape = RoundedCornerShape(14.dp),
                                ) {
                                    Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(8.dp))
                                    Text(if (home.paired) "继续扫码添加另一台电脑" else "立即扫码绑定电脑")
                                }
                            }
                            else -> {
                                Text(
                                    if (home.serviceRunning) "✓ 后台近场服务正在运行" else "后台近场服务尚未启动",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = if (home.serviceRunning) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                if (!home.serviceRunning) {
                                    FilledTonalButton(
                                        onClick = onToggleService,
                                        modifier = Modifier.fillMaxWidth().height(42.dp),
                                        shape = RoundedCornerShape(14.dp),
                                    ) {
                                        Icon(Icons.Rounded.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(Modifier.width(6.dp))
                                        Text("立即启动后台近场服务")
                                    }
                                }
                            }
                        }
                    }
                }

                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    steps.indices.forEach { idx ->
                        val active = idx == stepIndex
                        val dotWidth by animateDpAsState(
                            targetValue = if (active) 24.dp else 8.dp,
                            animationSpec = spring(stiffness = Spring.StiffnessMediumLow),
                            label = "onboardingDotW",
                        )
                        Box(
                            modifier = Modifier
                                .height(8.dp)
                                .width(dotWidth)
                                .clip(CircleShape)
                                .background(
                                    if (active) MaterialTheme.colorScheme.primary
                                    else MaterialTheme.colorScheme.outlineVariant
                                )
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    if (stepIndex > 0) {
                        OutlinedButton(
                            onClick = { stepIndex-- },
                            modifier = Modifier.weight(1f).height(44.dp),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Text("上一步")
                        }
                    }
                    Button(
                        onClick = {
                            if (stepIndex < steps.lastIndex) stepIndex++ else onFinish()
                        },
                        modifier = Modifier.weight(1f).height(44.dp),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Text(if (stepIndex < steps.lastIndex) "下一步" else "开始使用")
                    }
                }
            }
        }
    }
}

@Composable
private fun HomeScreen(
    stateHolder: State<HomeUiState>,
    onToggleService: () -> Unit,
    onRemoteCommand: (RemoteCommand) -> Unit,
    onSyncClipboard: (Boolean) -> Unit,
    onSavePcIp: (String) -> Unit,
    onRenamePcProfile: (KeyVault.SavedPcProfile, String) -> Unit,
    onRejectSuggestedModel: (KeyVault.SavedPcProfile) -> Unit,
    onGoPair: () -> Unit,
    onGoSettings: () -> Unit,
) {
    val state = stateHolder.value
    var showPcIpDialog by remember { mutableStateOf(false) }
    var pcIpDraft by remember { mutableStateOf("") }

    if (showPcIpDialog) {
        AlertDialog(
            onDismissRequest = { showPcIpDialog = false },
            icon = { Icon(Icons.Rounded.Lan, contentDescription = null) },
            title = { Text("设置电脑局域网 IP") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "开启 P2P 通道后会自动识别电脑 IP；若尚未自动获取，可手动填写电脑局域网 IP（端口 ${PcControlClient.DEFAULT_PORT}）。",
                        fontSize = 13.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = pcIpDraft,
                        onValueChange = { pcIpDraft = it },
                        singleLine = true,
                        label = { Text("电脑 IP") },
                        placeholder = { Text("例如 192.168.1.100") },
                        keyboardOptions = KeyboardOptions(
                            capitalization = KeyboardCapitalization.None,
                            autoCorrectEnabled = false,
                            keyboardType = KeyboardType.Uri,
                        ),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        onSavePcIp(pcIpDraft)
                        showPcIpDialog = false
                    }
                ) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showPcIpDialog = false }) { Text("取消") }
            }
        )
    }
    val active = state.serviceRunning && state.advertising && state.btOn
    val targetCardColor = when {
        active -> MaterialTheme.colorScheme.primaryContainer
        state.serviceRunning -> MaterialTheme.colorScheme.secondaryContainer
        !state.paired -> MaterialTheme.colorScheme.surfaceContainerHigh
        else -> MaterialTheme.colorScheme.surfaceContainer
    }
    val targetContentColor = when {
        active -> MaterialTheme.colorScheme.onPrimaryContainer
        state.serviceRunning -> MaterialTheme.colorScheme.onSecondaryContainer
        else -> MaterialTheme.colorScheme.onSurface
    }
    val cardColor by animateColorAsState(targetCardColor, tween(320), label = "heroBg")
    val contentColor by animateColorAsState(targetContentColor, tween(320), label = "heroFg")

    val statusHeadline = when {
        !state.paired -> "尚未配对电脑"
        active -> "正在广播，保护中"
        state.serviceRunning && !state.btOn -> "等待蓝牙开启"
        state.serviceRunning -> "服务运行中"
        else -> "服务未启动"
    }
    val statusSub = when {
        !state.paired -> "前往「配对」页扫描电脑终端二维码即可绑定"
        active -> "电脑可通过 BLE 挑战应答安全确认手机在附近"
        state.serviceRunning && !state.btOn -> "请打开系统蓝牙，广播将自动恢复"
        state.serviceRunning -> "正在初始化 BLE GATT 服务…"
        else -> "点击下方按钮开始广播"
    }

    state.activeSuggestedPc?.let { suggestedPc ->
        val recModel = suggestedPc.suggestedModel
        if (!recModel.isNullOrBlank()) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "检测到电脑型号：$recModel，是否替换当前名称「${suggestedPc.name}」？",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilledTonalButton(onClick = { onRenamePcProfile(suggestedPc, recModel) }) {
                            Text("使用推荐型号")
                        }
                        TextButton(onClick = { onRejectSuggestedModel(suggestedPc) }) {
                            Text("保留名称")
                        }
                    }
                }
            }
        }
    }

    Card(
        modifier = Modifier.guideAnchor("service").fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.cardColors(containerColor = cardColor, contentColor = contentColor)
    ) {
        Column(modifier = Modifier.padding(22.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                Box(
                    modifier = Modifier.size(56.dp),
                    contentAlignment = Alignment.Center
                ) {
                    if (active) {
                        val pulseTransition = rememberInfiniteTransition(label = "pulse")
                        val pulseScaleState = pulseTransition.animateFloat(
                            initialValue = 1f,
                            targetValue = 1.28f,
                            animationSpec = infiniteRepeatable(tween(1500), RepeatMode.Reverse),
                            label = "pulseScale"
                        )
                        val pulseAlphaState = pulseTransition.animateFloat(
                            initialValue = 0.24f,
                            targetValue = 0.04f,
                            animationSpec = infiniteRepeatable(tween(1500), RepeatMode.Reverse),
                            label = "pulseAlpha"
                        )
                        Box(
                            modifier = Modifier
                                .size(52.dp)
                                .graphicsLayer {
                                    scaleX = pulseScaleState.value
                                    scaleY = pulseScaleState.value
                                    alpha = pulseAlphaState.value
                                }
                                .clip(CircleShape)
                                .background(contentColor)
                        )
                    }
                    Box(
                        modifier = Modifier
                            .size(52.dp)
                            .clip(CircleShape)
                            .background(contentColor.copy(alpha = 0.12f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = when {
                                active -> Icons.AutoMirrored.Rounded.BluetoothSearching
                                !state.paired -> Icons.Rounded.QrCodeScanner
                                !state.btOn -> Icons.Rounded.BluetoothDisabled
                                else -> Icons.Rounded.Bluetooth
                            },
                            contentDescription = null,
                            modifier = Modifier.size(28.dp)
                        )
                    }
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(statusHeadline, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(2.dp))
                    Text(statusSub, fontSize = 13.sp, color = contentColor.copy(alpha = 0.8f))
                }
            }

            if (state.ringing) {
                val ctx = androidx.compose.ui.platform.LocalContext.current
                Button(
                    onClick = {
                        try {
                            ctx.startService(
                                Intent(ctx, ProximityService::class.java).setAction(ProximityService.ACTION_STOP_RING)
                            )
                        } catch (_: Exception) {}
                    },
                    modifier = Modifier.fillMaxWidth().height(50.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                ) {
                    Icon(Icons.Rounded.NotificationsOff, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("停止查找响铃并恢复音量", fontWeight = FontWeight.SemiBold)
                }
            }

            if (!state.paired && !state.serviceRunning) {
                Button(
                    onClick = onGoPair,
                    modifier = Modifier.fillMaxWidth().height(50.dp),
                    shape = RoundedCornerShape(16.dp)
                ) {
                    Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("立即扫码配对")
                }
            } else {
                Button(
                    onClick = onToggleService,
                    modifier = Modifier.fillMaxWidth().height(50.dp),
                    shape = RoundedCornerShape(16.dp),
                    colors = if (state.serviceRunning) {
                        ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.surface,
                            contentColor = MaterialTheme.colorScheme.onSurface
                        )
                    } else {
                        ButtonDefaults.buttonColors()
                    }
                ) {
                    Icon(
                        if (state.serviceRunning) Icons.Rounded.Stop else Icons.Rounded.PlayArrow,
                        contentDescription = null
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(if (state.serviceRunning) "停止服务" else "启动服务", fontWeight = FontWeight.Medium)
                }
            }
        }
    }

    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        MetricCard(
            modifier = Modifier.weight(1f),
            icon = if (state.btOn) Icons.Rounded.BluetoothConnected else Icons.Rounded.BluetoothDisabled,
            title = "蓝牙状态",
            value = if (state.btOn) "已开启" else "未开启",
            good = state.btOn
        )
        MetricCard(
            modifier = Modifier.weight(1f),
            icon = Icons.Rounded.BatteryChargingFull,
            title = "电池白名单",
            value = if (state.batteryIgnored) "已忽略限制" else "需设置",
            good = state.batteryIgnored
        )
    }

    if (state.paired) {
        Card(
            modifier = Modifier.guideAnchor("remote").fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(Icons.Rounded.PhonelinkLock, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Text("远程遥控", fontWeight = FontWeight.Medium, fontSize = 15.sp, modifier = Modifier.weight(1f))
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHighest,
                        modifier = Modifier
                            .clip(RoundedCornerShape(10.dp))
                            .clickable {
                                pcIpDraft = state.lastPcIp ?: ""
                                showPcIpDialog = true
                            }
                    ) {
                        Text(
                            text = state.lastPcIp ?: "设置电脑 IP",
                            fontSize = 11.sp,
                            fontFamily = if (state.lastPcIp != null) FontFamily.Monospace else FontFamily.Default,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = { onRemoteCommand(RemoteCommand.UNLOCK_ONCE) },
                        enabled = !state.remoteBusy,
                        modifier = Modifier.weight(1f).height(44.dp),
                        shape = RoundedCornerShape(14.dp),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                    ) {
                        Icon(Icons.Rounded.LockOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("解锁", fontSize = 13.sp, fontWeight = FontWeight.Medium, maxLines = 1, softWrap = false)
                    }
                    Button(
                        onClick = { onRemoteCommand(RemoteCommand.LOCK_NOW) },
                        enabled = !state.remoteBusy,
                        modifier = Modifier.weight(1f).height(44.dp),
                        shape = RoundedCornerShape(14.dp),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer,
                            contentColor = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    ) {
                        Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("锁屏", fontSize = 13.sp, fontWeight = FontWeight.Medium, maxLines = 1, softWrap = false)
                    }
                    FilledTonalButton(
                        onClick = { onRemoteCommand(RemoteCommand.KEEP_ALIVE_15M) },
                        enabled = !state.remoteBusy,
                        modifier = Modifier.weight(1.15f).height(44.dp),
                        shape = RoundedCornerShape(14.dp),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp),
                    ) {
                        Icon(Icons.Rounded.Timer, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("保持15分", fontSize = 13.sp, fontWeight = FontWeight.Medium, maxLines = 1, softWrap = false)
                    }
                }
                var showLockLogDialog by remember { mutableStateOf(false) }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = { onRemoteCommand(RemoteCommand.STATUS) }, enabled = !state.remoteBusy) {
                        Text(if (state.remoteBusy) "正在连接…" else "查询状态 · 局域网优先")
                    }
                    TextButton(onClick = { showLockLogDialog = true }) {
                        Text("锁定/解锁日志")
                    }
                }
                val lastUnlocked = ProximityService.lastUnlockedPcName
                val lastLocked = ProximityService.lastLockedPcName
                if (lastUnlocked != null || lastLocked != null) {
                    Text(
                        text = "上台解锁：${lastUnlocked ?: "暂无"}  ·  上台锁定：${lastLocked ?: "暂无"}",
                        fontSize = 11.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (showLockLogDialog) {
                    val homeCtx = LocalContext.current
                    var logs by remember { mutableStateOf(ProximityService.getLockLogs(homeCtx)) }
                    val fmt = remember { java.text.SimpleDateFormat("MM-dd HH:mm:ss", java.util.Locale.getDefault()) }
                    AlertDialog(
                        onDismissRequest = { showLockLogDialog = false },
                        title = { Text("锁定与解锁日志") },
                        text = {
                            if (logs.isEmpty()) {
                                Text("暂无锁定或解锁记录。")
                            } else {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .heightIn(max = 360.dp)
                                        .verticalScroll(rememberScrollState()),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    logs.forEach { entry ->
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.SpaceBetween,
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    "${if (entry.locked) "🔒" else "🔓"} ${entry.pcName} · ${if (entry.locked) "已锁定" else "已解锁"}",
                                                    fontWeight = FontWeight.Medium,
                                                    fontSize = 13.sp
                                                )
                                                Text(
                                                    entry.detail,
                                                    fontSize = 11.5.sp,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                                )
                                            }
                                            Text(
                                                fmt.format(java.util.Date(entry.timeMs)),
                                                fontSize = 11.sp,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                    }
                                }
                            }
                        },
                        confirmButton = {
                            TextButton(onClick = { showLockLogDialog = false }) { Text("关闭") }
                        },
                        dismissButton = {
                            if (logs.isNotEmpty()) {
                                TextButton(onClick = {
                                    ProximityService.clearLockLogs(homeCtx)
                                    logs = emptyList()
                                }) { Text("清空") }
                            }
                        }
                    )
                }
                if (state.remoteStatusText != null) {
                    Text(
                        text = state.remoteStatusText,
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        Card(
            modifier = Modifier.guideAnchor("clip").fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
        ) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Text("局域网剪贴板同步", fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
                }
                Text(
                    text = state.clipboardStatusText ?: "同一局域网下自动双向同步（以最新一条为准 · TCP ${ClipboardSyncClient.DEFAULT_PORT}）",
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (!state.clipboardPreview.isNullOrBlank()) {
                    Text(
                        text = "最近内容：${state.clipboardPreview.replace("\n", " ").take(60)}",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }
        }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Rounded.VerifiedUser, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Text("最近挑战应答（括号内为当时手机状态）", fontWeight = FontWeight.Medium, fontSize = 15.sp)
            }
            Text(
                text = if (state.p2pListening) {
                    "${state.lastChallengeText}\nP2P TCP 端口 ${P2pChallengeServer.DEFAULT_PORT} 监听中"
                } else {
                    state.lastChallengeText
                },
                fontSize = 14.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (state.lastError != null) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.errorContainer
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            Icons.Rounded.WarningAmber,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            state.lastError,
                            fontSize = 13.sp,
                            color = MaterialTheme.colorScheme.onErrorContainer
                        )
                    }
                }
            }
        }
    }

    if (!state.batteryIgnored || !state.blePermGranted) {
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(24.dp))
                .clickable { onGoSettings() },
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer)
        ) {
            Row(
                modifier = Modifier.padding(18.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Icon(Icons.Rounded.TipsAndUpdates, contentDescription = null)
                Column(modifier = Modifier.weight(1f)) {
                    Text("建议完善后台保活设置", fontWeight = FontWeight.Medium)
                    Text("避免小米/HyperOS 息屏清理服务导致断开", fontSize = 12.sp)
                }
                Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null)
            }
        }
    }
}

@Composable
private fun MetricCard(
    modifier: Modifier,
    icon: ImageVector,
    title: String,
    value: String,
    good: Boolean,
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(
                icon,
                contentDescription = null,
                tint = if (good) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
            )
            Text(title, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun InterconnectScreen(
    stateHolder: State<InterconnectUiState>,
    onSendFileToPc: () -> Unit,
    onShareFileToChosenPc: () -> Unit,
    onSendUrlToPc: (String) -> Unit,
    onMediaControl: (Byte) -> Unit,
    onToggleNotifMirror: (Boolean) -> Unit,
    onOpenNotifListenerSettings: () -> Unit,
    onSendTestNotification: () -> Unit,
    onRebindNotifListener: () -> Unit,
    onToggleMirror: () -> Unit,
    onScanDirectQr: () -> Unit,
) {
    val state = stateHolder.value
    var urlDraft by remember { mutableStateOf("") }

    SectionTitle("屏幕投屏与电脑反控")
    Card(
        modifier = Modifier.guideAnchor("mirror").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                if (state.mirroringActive) "正在向电脑实时投屏，电脑鼠标可直接触控手机"
                else "需电脑端打开「手机投屏」窗口，或由电脑端直接发起拉流（需 Root）",
                fontSize = 12.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Button(
                onClick = onToggleMirror,
                modifier = Modifier.fillMaxWidth().height(46.dp),
                shape = RoundedCornerShape(14.dp),
                colors = if (state.mirroringActive) ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.error
                ) else ButtonDefaults.buttonColors()
            ) {
                Icon(
                    if (state.mirroringActive) Icons.Rounded.StopScreenShare else Icons.Rounded.ScreenShare,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(Modifier.width(8.dp))
                Text(if (state.mirroringActive) "停止投屏到电脑" else "开始投屏到电脑（Root 投屏）")
            }
        }
    }

    SectionTitle("跨设备文件与链接互传")
    Card(
        modifier = Modifier.guideAnchor("file").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = onSendFileToPc,
                enabled = !state.interconnectBusy,
                modifier = Modifier.fillMaxWidth().height(46.dp),
                shape = RoundedCornerShape(14.dp)
            ) {
                Icon(Icons.Rounded.UploadFile, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(if (state.interconnectBusy) "正在传输…" else "选择文件 / 图片发送到电脑")
            }
            OutlinedButton(
                onClick = onShareFileToChosenPc,
                enabled = !state.interconnectBusy,
                modifier = Modifier.fillMaxWidth().height(44.dp),
                shape = RoundedCornerShape(14.dp)
            ) {
                Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("选择文件并发送到指定设备")
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = urlDraft,
                    onValueChange = { urlDraft = it },
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                    label = { Text("网页链接") },
                    placeholder = { Text("https://...") },
                )
                FilledTonalButton(
                    onClick = {
                        val u = urlDraft.trim()
                        if (u.isNotEmpty()) {
                            onSendUrlToPc(u)
                            urlDraft = ""
                        }
                    },
                    modifier = Modifier.height(52.dp),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Text("电脑打开")
                }
            }
            if (state.interconnectBusy && state.interconnectProgress != null) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    LinearProgressIndicator(
                        progress = { state.interconnectProgress.coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)),
                    )
                    if (!state.interconnectProgressText.isNullOrBlank()) {
                        Text(
                            state.interconnectProgressText,
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
            if (!state.interconnectStatusText.isNullOrBlank()) {
                Text(state.interconnectStatusText, fontSize = 12.sp, color = MaterialTheme.colorScheme.primary)
            }
        }
    }

    SectionTitle("电脑媒体与音量控制")
    Card(
        modifier = Modifier.guideAnchor("media").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(onClick = { onMediaControl(InterconnectClient.MEDIA_PREVIOUS) }, modifier = Modifier.weight(1f)) {
                    Icon(Icons.Rounded.SkipPrevious, contentDescription = "上一曲")
                }
                Button(onClick = { onMediaControl(InterconnectClient.MEDIA_PLAY_PAUSE) }, modifier = Modifier.weight(1.2f)) {
                    Icon(Icons.Rounded.PlayArrow, contentDescription = "播放/暂停")
                }
                FilledTonalButton(onClick = { onMediaControl(InterconnectClient.MEDIA_NEXT) }, modifier = Modifier.weight(1f)) {
                    Icon(Icons.Rounded.SkipNext, contentDescription = "下一曲")
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(onClick = { onMediaControl(InterconnectClient.MEDIA_VOL_DOWN) }, modifier = Modifier.weight(1f)) {
                    Icon(Icons.Rounded.VolumeDown, contentDescription = "音量-")
                }
                FilledTonalButton(onClick = { onMediaControl(InterconnectClient.MEDIA_VOL_MUTE) }, modifier = Modifier.weight(1f)) {
                    Icon(Icons.Rounded.VolumeOff, contentDescription = "静音")
                }
                FilledTonalButton(onClick = { onMediaControl(InterconnectClient.MEDIA_VOL_UP) }, modifier = Modifier.weight(1f)) {
                    Icon(Icons.Rounded.VolumeUp, contentDescription = "音量+")
                }
            }
        }
    }

    SynoShareSection()

    SynoTouchpadAndExtrasSection(pcHost = state.lastPcIp)

    SectionTitle("通知镜像到电脑")
    Card(
        modifier = Modifier.guideAnchor("notify").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column {
            SwitchRow(
                icon = Icons.Rounded.NotificationsActive,
                title = "转发手机通知到电脑",
                subtitle = "将微信、短信等通知加密镜像到电脑 Windows 通知中心",
                checked = state.notificationMirrorEnabled,
                onCheckedChange = onToggleNotifMirror
            )
            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            ActionRow(
                icon = Icons.Rounded.AdminPanelSettings,
                title = "系统通知使用权设置",
                subtitle = when {
                    state.notifListenerGranted && state.notifListenerConnected ->
                        "已授权 · 监听服务已连接"
                    state.notifListenerGranted ->
                        "已授权 · 监听服务未连接（更新后或被杀后台时可点下方重连）"
                    else ->
                        "未授权 · 需在系统列表中勾选「SynoConnect 通知镜像」"
                },
                badgeOk = state.notifListenerGranted && state.notifListenerConnected,
                onClick = onOpenNotifListenerSettings
            )
            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            Column(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                val diagLine = buildString {
                    append("监听状态：")
                    append(
                        when {
                            !state.notifListenerGranted -> "未授权"
                            state.notifListenerConnected -> "已连接"
                            else -> "已授权但未绑定"
                        }
                    )
                    append(" · 目标电脑：")
                    append(state.lastPcIp ?: "未发现")
                    if (!state.batteryIgnored) {
                        append("（建议加入电池白名单防后台断联）")
                    }
                }
                Text(
                    text = diagLine,
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = "最近转发：${state.notifLastStatus}",
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.primary,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = onSendTestNotification,
                        enabled = !state.notifTestBusy,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Icon(Icons.Rounded.NotificationsActive, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(if (state.notifTestBusy) "发送中…" else "发送测试通知")
                    }
                    FilledTonalButton(
                        onClick = onRebindNotifListener,
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text("重连监听")
                    }
                }
            }
        }
    }

    if (android.os.Build.VERSION.SDK_INT >= 29 && state.savedPcs.isNotEmpty()) {
        val ctx = LocalContext.current
        val scope = rememberCoroutineScope()
        var directConnecting by remember { mutableStateOf(false) }
        var directError by remember { mutableStateOf<String?>(null) }
        SectionTitle("Wi-Fi Direct 无线直连（无共同局域网备用）")
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
        ) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    "已配对设备支持通过局域网或蓝牙自动协商临时直连（免扫码），仅在没有共同 Wi-Fi 时备用。可能暂时断开原 Wi-Fi，30 分钟后自动结束。",
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (DirectWifi.status.value.isNotBlank()) {
                    Text(DirectWifi.status.value, fontSize = 12.sp, color = MaterialTheme.colorScheme.primary)
                }
                if (!directError.isNullOrBlank()) {
                    Text(directError!!, fontSize = 12.sp, color = MaterialTheme.colorScheme.error)
                }
                Button(
                    onClick = {
                        if (DirectWifi.active.value) {
                            DirectWifi.stop()
                            directError = null
                        } else {
                            directConnecting = true
                            directError = null
                            scope.launch(Dispatchers.IO) {
                                val (ok, res) = InterconnectClient.requestWifiDirectCode(ctx, state.lastPcIp)
                                withContext(Dispatchers.Main) {
                                    directConnecting = false
                                    if (ok) {
                                        DirectWifi.start(ctx, res)
                                    } else {
                                        directError = res
                                    }
                                }
                            }
                        }
                    },
                    enabled = !directConnecting,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                ) {
                    Text(
                        when {
                            directConnecting -> "正在向电脑申请直连…"
                            DirectWifi.active.value -> "断开无线直连"
                            else -> "一键无线直连（免扫码）"
                        }
                    )
                }
                if (!DirectWifi.active.value) {
                    TextButton(
                        onClick = onScanDirectQr,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("扫码连接直连码（备用）")
                    }
                }
            }
        }
    }
}

@Composable
private fun PairScreen(
    stateHolder: State<PairUiState>,
    onScanQr: () -> Unit,
    onPasteFromClipboard: () -> String?,
    onManualPair: (String) -> Boolean,
    onExportV2PublicKey: () -> Unit,
    onCopyV2PublicKey: (String) -> Unit,
    onRequestUnpair: () -> Unit,
    onSavePcProfile: (String) -> Unit,
    onSwitchPcProfile: (KeyVault.SavedPcProfile) -> Unit,
    onRenamePcProfile: (KeyVault.SavedPcProfile, String) -> Unit,
    onRejectSuggestedModel: (KeyVault.SavedPcProfile) -> Unit,
    onUnbindPcProfile: (KeyVault.SavedPcProfile) -> Unit,
) {
    val state = stateHolder.value
    var showManual by remember { mutableStateOf(false) }
    var manualText by remember { mutableStateOf("") }
    var pcNameDraft by remember { mutableStateOf("") }
    var renameTarget by remember { mutableStateOf<KeyVault.SavedPcProfile?>(null) }
    var renameDraft by remember { mutableStateOf("") }
    var unbindTarget by remember { mutableStateOf<KeyVault.SavedPcProfile?>(null) }

    renameTarget?.let { target ->
        val recModel = target.suggestedModel ?: target.detectedModel
        AlertDialog(
            onDismissRequest = { renameTarget = null },
            title = { Text("重命名电脑") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = renameDraft,
                        onValueChange = { renameDraft = it },
                        singleLine = true,
                        label = { Text("电脑名称") },
                        placeholder = { Text("例如：家里电脑 / 公司电脑") },
                    )
                    if (!recModel.isNullOrBlank() && recModel != renameDraft.trim()) {
                        FilledTonalButton(
                            onClick = { renameDraft = recModel },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Text("填入推荐型号：$recModel")
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        if (renameDraft.isNotBlank()) onRenamePcProfile(target, renameDraft)
                        renameTarget = null
                    }
                ) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { renameTarget = null }) { Text("取消") }
            }
        )
    }

    unbindTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { unbindTarget = null },
            icon = { Icon(Icons.Rounded.LinkOff, contentDescription = null, tint = MaterialTheme.colorScheme.error) },
            title = { Text("解绑「${target.name}」？") },
            text = { Text("解绑后本机将不再自动连接该电脑，其他已绑定的电脑不受影响。如需恢复可重新扫码。") },
            confirmButton = {
                TextButton(
                    onClick = {
                        onUnbindPcProfile(target)
                        unbindTarget = null
                    }
                ) { Text("确认解绑", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = {
                TextButton(onClick = { unbindTarget = null }) { Text("取消") }
            }
        )
    }

    Card(
        modifier = Modifier.guideAnchor("pair").fillMaxWidth(),
        shape = RoundedCornerShape(28.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (state.paired) MaterialTheme.colorScheme.primaryContainer
            else MaterialTheme.colorScheme.surfaceContainer
        )
    ) {
        Column(
            modifier = Modifier.padding(22.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(68.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    if (state.paired) Icons.Rounded.Verified else Icons.Rounded.QrCodeScanner,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(34.dp)
                )
            }
            Text(
                if (state.paired) "已与电脑安全绑定" else "扫码绑定电脑",
                fontSize = 19.sp,
                fontWeight = FontWeight.SemiBold
            )
            Text(
                text = if (state.paired) {
                    "密钥保护级别：${state.securityLevel}（不可导出）。如需更换电脑，请重新扫码。"
                } else {
                    "在电脑端运行 btp pair 或打开 SynoConnect 桌面应用，扫描二维码即可完成密钥交换。"
                },
                fontSize = 13.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(4.dp))
            Button(
                onClick = onScanQr,
                modifier = Modifier.fillMaxWidth().height(52.dp),
                shape = RoundedCornerShape(16.dp)
            ) {
                Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(if (state.paired) "扫码绑定新电脑（保留已有电脑）" else "扫码配对电脑", fontWeight = FontWeight.Medium)
            }
            if (state.paired) {
                TextButton(onClick = onRequestUnpair) {
                    Icon(Icons.Rounded.LinkOff, contentDescription = null, modifier = Modifier.size(18.dp), tint = MaterialTheme.colorScheme.error)
                    Spacer(Modifier.width(6.dp))
                    Text("解绑当前活跃电脑", color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }

    SectionTitle("已绑定电脑管理（多台自动切换）")
    Card(
        modifier = Modifier.guideAnchor("pcs").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                "支持同时绑定家中与公司的多台电脑，走近哪台自动识别切换；若某台电脑解除了绑定，下次靠近时本机会弹出提醒。",
                fontSize = 12.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (state.activePcIdB64 != null && state.savedPcs.none { it.pcIdB64 == state.activePcIdB64 }) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = pcNameDraft,
                        onValueChange = { pcNameDraft = it },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                        label = { Text("当前电脑备注名") },
                        placeholder = { Text("例如：家里台式机 / 公司笔记本") },
                    )
                    FilledTonalButton(
                        onClick = {
                            onSavePcProfile(pcNameDraft)
                            pcNameDraft = ""
                        },
                        modifier = Modifier.height(52.dp),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text("加入列表")
                    }
                }
            }
            if (state.savedPcs.isEmpty()) {
                Text("暂无已绑定电脑，请点击上方按钮扫码绑定", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                state.savedPcs.forEach { pc ->
                    val isActive = pc.pcIdB64 == state.activePcIdB64
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = if (isActive) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
                        else MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Text(pc.name, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                                        if (isActive) {
                                            Text(
                                                "当前活跃",
                                                fontSize = 10.sp,
                                                fontWeight = FontWeight.Medium,
                                                color = MaterialTheme.colorScheme.primary,
                                                modifier = Modifier
                                                    .clip(RoundedCornerShape(6.dp))
                                                    .background(MaterialTheme.colorScheme.primaryContainer)
                                                    .padding(horizontal = 6.dp, vertical = 2.dp),
                                            )
                                        }
                                        if (pc.unboundByPc) {
                                            Text(
                                                "已被电脑解绑",
                                                fontSize = 10.sp,
                                                fontWeight = FontWeight.Medium,
                                                color = MaterialTheme.colorScheme.onErrorContainer,
                                                modifier = Modifier
                                                    .clip(RoundedCornerShape(6.dp))
                                                    .background(MaterialTheme.colorScheme.errorContainer)
                                                    .padding(horizontal = 6.dp, vertical = 2.dp),
                                            )
                                        }
                                    }
                                    Text(
                                        if (pc.unboundByPc) "该电脑已解除配对，请重新扫码绑定"
                                        else "IP：${pc.ip ?: "自动发现"}",
                                        fontSize = 12.sp,
                                        color = if (pc.unboundByPc) MaterialTheme.colorScheme.error
                                        else MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            val suggestedModel = pc.suggestedModel
                            if (!pc.unboundByPc && suggestedModel != null) {
                                Text("检测到电脑型号：$suggestedModel。是否替换「${pc.name}」？")
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    TextButton(onClick = { onRenamePcProfile(pc, suggestedModel) }) { Text("使用型号") }
                                    TextButton(onClick = { onRejectSuggestedModel(pc) }) { Text("保留名称") }
                                }
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.End,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                if (!isActive && !pc.unboundByPc) {
                                    TextButton(onClick = { onSwitchPcProfile(pc) }) {
                                        Text("切换")
                                    }
                                }
                                TextButton(onClick = {
                                    renameTarget = pc
                                    renameDraft = pc.name
                                }) {
                                    Text("重命名")
                                }
                                TextButton(onClick = { unbindTarget = pc }) {
                                    Text("解绑", color = MaterialTheme.colorScheme.error)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (state.paired) {
        Card(
            modifier = Modifier.guideAnchor("key").fillMaxWidth(),
            shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
        ) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            Icons.Rounded.Key,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(22.dp)
                        )
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            "协议 v2 · 硬件公钥 (ECDSA P-256)",
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            "私钥由安全硬件保护且不可导出，仅导出公钥供电脑导入",
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    color = if (state.v2KeyExists) {
                        MaterialTheme.colorScheme.secondaryContainer
                    } else {
                        MaterialTheme.colorScheme.surfaceContainerHigh
                    }
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val badgeFg = if (state.v2KeyExists) {
                            MaterialTheme.colorScheme.onSecondaryContainer
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        }
                        Icon(
                            if (state.v2KeyExists) Icons.Rounded.VerifiedUser else Icons.Rounded.Security,
                            contentDescription = null,
                            tint = badgeFg,
                            modifier = Modifier.size(18.dp)
                        )
                        Text("硬件安全级别", fontSize = 12.sp, color = badgeFg.copy(alpha = 0.85f))
                        Spacer(Modifier.weight(1f))
                        Text(
                            state.v2SecurityLevel,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Medium,
                            color = badgeFg
                        )
                    }
                }

                AnimatedVisibility(visible = state.v2PublicKeyCode != null) {
                    val code = state.v2PublicKeyCode ?: ""
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHighest,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                        ) {
                            SelectionContainer {
                                Text(
                                    text = code,
                                    modifier = Modifier.padding(12.dp),
                                    fontFamily = FontFamily.Monospace,
                                    fontSize = 12.sp,
                                    lineHeight = 17.sp,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                        }
                        Text(
                            "在电脑端 SynoConnect「配对」页或运行 btp v2 import 粘贴上方公钥串即可完成绑定。",
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                val exportedCode = state.v2PublicKeyCode
                if (exportedCode == null) {
                    Button(
                        onClick = onExportV2PublicKey,
                        enabled = !state.v2Generating,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        if (state.v2Generating) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary
                            )
                            Spacer(Modifier.width(8.dp))
                            Text("正在生成硬件密钥…", fontWeight = FontWeight.Medium)
                        } else {
                            Icon(Icons.Rounded.Key, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("生成并导出 v2 硬件公钥", fontWeight = FontWeight.Medium)
                        }
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Button(
                            onClick = { onCopyV2PublicKey(exportedCode) },
                            modifier = Modifier
                                .weight(1f)
                                .height(46.dp),
                            shape = RoundedCornerShape(14.dp)
                        ) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("复制公钥串", fontWeight = FontWeight.Medium)
                        }
                        OutlinedButton(
                            onClick = onExportV2PublicKey,
                            enabled = !state.v2Generating,
                            modifier = Modifier.height(46.dp),
                            shape = RoundedCornerShape(14.dp)
                        ) {
                            if (state.v2Generating) {
                                CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                            } else {
                                Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                            }
                            Spacer(Modifier.width(6.dp))
                            Text("重新导出")
                        }
                    }
                }
            }
        }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(24.dp))
                    .clickable { showManual = !showManual }
                    .padding(horizontal = 16.dp, vertical = 18.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(Icons.Rounded.ContentPaste, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text("无法扫码？手动粘贴配对串", fontWeight = FontWeight.Medium)
                    Text("以 btp1: 开头的 71 个字符", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Icon(
                    if (showManual) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = null
                )
            }

            AnimatedVisibility(visible = showManual) {
                Column(
                    modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedTextField(
                        value = manualText,
                        onValueChange = { manualText = it },
                        modifier = Modifier.fillMaxWidth(),
                        minLines = 3,
                        shape = RoundedCornerShape(16.dp),
                        textStyle = LocalTextStyle.current.copy(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
                        keyboardOptions = KeyboardOptions(
                            capitalization = KeyboardCapitalization.None,
                            autoCorrectEnabled = false,
                            keyboardType = KeyboardType.Password,
                        ),
                        label = { Text("配对串") },
                        placeholder = { Text("btp1:...") },
                        supportingText = {
                            if (manualText.isNotBlank()) {
                                Text("已输入 ${BtpProtocol.normalize(manualText).length} / ${5 + BtpProtocol.CODE_BODY_LEN} 字符")
                            }
                        }
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedButton(
                            onClick = { onPasteFromClipboard()?.let { manualText = it } },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(14.dp)
                        ) {
                            Text("粘贴")
                        }
                        Button(
                            onClick = {
                                if (onManualPair(manualText)) manualText = ""
                            },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(14.dp)
                        ) {
                            Text("确认配对")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    stateHolder: State<SettingsUiState>,
    onToggleRequireUnlocked: (Boolean) -> Unit,
    onToggleAutoStart: (Boolean) -> Unit,
    onToggleP2pEnabled: (Boolean) -> Unit,
    onToggleLowBatteryGuard: (Boolean) -> Unit,
    onChangeLowBatteryThreshold: (Int) -> Unit,
    onToggleAutoClipboardSync: (Boolean) -> Unit,
    onToggleBgClipboardAutoRelay: (Boolean) -> Unit,
    onChangeThemeMode: (String) -> Unit,
    onRequestPermissions: () -> Unit,
    onRequestBatteryWhitelist: () -> Unit,
    onOpenAppDetails: () -> Unit,
    onOpenXiaomiAutostart: () -> Unit,
    onCheckAppUpdate: () -> Unit,
    onToggleRootSilentUpdate: (Boolean) -> Unit,
    onRecheckRoot: () -> Unit,
    onRootGrantKeepAlive: () -> Unit,
    onRootGrantClipboard: () -> Unit,
    onShowOnboarding: () -> Unit,
    onShowCompleteGuide: () -> Unit,
    dockTabOrder: List<AppTab>,
    dockHiddenTabs: Set<AppTab>,
    onUpdateDockPrefs: (List<AppTab>, Set<AppTab>) -> Unit,
) {
    val state = stateHolder.value
    SectionTitle("外观")
    Card(
        modifier = Modifier.guideAnchor("theme").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(8.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf(
                "light" to "浅色",
                "system" to "跟随系统",
                "dark" to "深色"
            ).forEach { (mode, label) ->
                val selected = state.themeMode == mode
                val bg by animateColorAsState(
                    if (selected) MaterialTheme.colorScheme.primaryContainer else Color.Transparent,
                    spring(stiffness = Spring.StiffnessMediumLow),
                    label = "themeBg"
                )
                val fg by animateColorAsState(
                    if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                    tween(180),
                    label = "themeFg"
                )
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(40.dp)
                        .clip(RoundedCornerShape(18.dp))
                        .background(bg)
                        .clickable { onChangeThemeMode(mode) },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = label,
                        fontSize = 14.sp,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                        color = fg
                    )
                }
            }
        }
    }

    SectionTitle("安全与运行")
    Card(
        modifier = Modifier.guideAnchor("security").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column {
            SwitchRow(
                icon = Icons.Rounded.Lock,
                title = "仅手机已解锁时响应",
                subtitle = "开启后手机锁屏时不回应挑战，防止手机被盗被用于解锁电脑",
                checked = state.requireUnlocked,
                onCheckedChange = onToggleRequireUnlocked
            )
            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            SwitchRow(
                icon = Icons.Rounded.PowerSettingsNew,
                title = "开机自动启动服务",
                subtitle = "已配对且授予自启动权限时，重启后自动恢复广播",
                checked = state.autoStartOnBoot,
                onCheckedChange = onToggleAutoStart
            )
            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            SwitchRow(
                icon = Icons.Rounded.WifiTethering,
                title = "启用 P2P TCP 挑战服务",
                subtitle = "默认关闭。仅在使用 Wi-Fi Direct / 局域网近场通道时开启（端口 ${P2pChallengeServer.DEFAULT_PORT}）",
                checked = state.p2pEnabled,
                onCheckedChange = onToggleP2pEnabled
            )
            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            val batteryDesc = buildString {
                append("电量低于 ${state.lowBatteryThreshold}% 时提醒并暂停断联锁屏，恢复后自动开启")
                state.batteryPercent?.let { append("（当前 $it%）") }
                if (state.lowBatteryLockPaused) append(" · 已暂停")
            }
            SwitchRow(
                icon = Icons.Rounded.BatteryAlert,
                title = "低电量自动暂停断联锁屏",
                subtitle = batteryDesc,
                checked = state.lowBatteryGuardEnabled,
                onCheckedChange = onToggleLowBatteryGuard
            )
            if (state.lowBatteryGuardEnabled) {
                Column(modifier = Modifier.padding(start = 56.dp, end = 20.dp, bottom = 14.dp)) {
                    // 拖动时只更新本地状态；松手后再写偏好 + 通知服务（原实现每个拖动帧都写偏好、发 startService 并全量刷新，滑块卡顿跳动）
                    var sliderValue by remember(state.lowBatteryThreshold) {
                        mutableStateOf(state.lowBatteryThreshold.toFloat())
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "低电量阈值",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = "${((sliderValue / 5f).roundToInt() * 5)}%",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    Slider(
                        value = sliderValue,
                        onValueChange = { sliderValue = it },
                        onValueChangeFinished = {
                            val pct = ((sliderValue / 5f).roundToInt() * 5).coerceIn(5, 50)
                            if (pct != state.lowBatteryThreshold) onChangeLowBatteryThreshold(pct)
                        },
                        valueRange = 5f..50f,
                        steps = 8
                    )
                }
            }
            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            SwitchRow(
                icon = Icons.Rounded.ContentPaste,
                title = "回到前台自动双向同步剪贴板",
                subtitle = "切回 SynoConnect 时自动与电脑同步一次最新剪贴板",
                checked = state.autoClipboardSync,
                onCheckedChange = onToggleAutoClipboardSync
            )
            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            SwitchRow(
                icon = Icons.Rounded.Bolt,
                title = "后台复制自动瞬读（无感知同步）",
                subtitle = "其他应用复制后自动弹出 1x1 透明窗口瞬间读取并推给电脑（需开启「后台弹出界面」；也可在控制中心添加「同步剪贴板」磁贴或点通知栏按钮）",
                checked = state.bgClipboardAutoRelay,
                onCheckedChange = onToggleBgClipboardAutoRelay
            )
        }
    }

    SectionTitle("权限与后台保活（小米 / HyperOS 必看）")
    Card(
        modifier = Modifier.guideAnchor("permission").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column {
            ActionRow(
                icon = Icons.Rounded.Security,
                title = "蓝牙与通知权限",
                subtitle = if (state.blePermGranted && state.notifyPermGranted) "已授予" else "点击授予",
                badgeOk = state.blePermGranted && state.notifyPermGranted,
                onClick = onRequestPermissions
            )
            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            ActionRow(
                icon = Icons.Rounded.BatterySaver,
                title = "忽略电池优化",
                subtitle = if (state.batteryIgnored) "已在白名单" else "建议设为无限制",
                badgeOk = state.batteryIgnored,
                onClick = onRequestBatteryWhitelist
            )
            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            ActionRow(
                icon = Icons.Rounded.RocketLaunch,
                title = "小米：自启动设置",
                subtitle = "允许 SynoConnect 在后台自动启动",
                badgeOk = null,
                onClick = onOpenXiaomiAutostart
            )
            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            ActionRow(
                icon = Icons.Rounded.SettingsApplications,
                title = "小米：省电策略（应用详情）",
                subtitle = "在应用信息中将省电策略设为「无限制」并锁定后台",
                badgeOk = null,
                onClick = onOpenAppDetails
            )
        }
    }

    SectionTitle("Root 专属增强")
    Card(
        modifier = Modifier.guideAnchor("root").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Icon(
                    Icons.Rounded.AdminPanelSettings,
                    contentDescription = null,
                    tint = if (state.rootAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        if (state.rootAvailable) "已获取 Root 权限" else "未检测到 Root 权限",
                        fontWeight = FontWeight.Medium
                    )
                    Text(
                        state.rootStatusText ?: "支持静默 OTA 更新、AppOps 后台剪切板、一键保活与加密投屏触控",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                TextButton(onClick = onRecheckRoot, enabled = !state.rootBusy) {
                    Text("检测")
                }
            }

            SwitchRow(
                icon = Icons.Rounded.SystemUpdate,
                title = "P2P 更新静默安装",
                subtitle = "下载新版后直接通过 pm install 静默安装并重启，无需系统安装器弹窗",
                checked = state.rootSilentUpdate,
                onCheckedChange = onToggleRootSilentUpdate
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = onRootGrantKeepAlive,
                    enabled = !state.rootBusy,
                    modifier = Modifier.weight(1f).height(44.dp),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Text("一键保活全开", fontSize = 13.sp)
                }
                OutlinedButton(
                    onClick = onRootGrantClipboard,
                    enabled = !state.rootBusy,
                    modifier = Modifier.weight(1f).height(44.dp),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Text("后台剪切板授权", fontSize = 13.sp)
                }
            }
        }
    }

    SectionTitle("关于与 P2P 更新")
    Card(
        modifier = Modifier.guideAnchor("about").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Icon(Icons.Rounded.Info, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                Column(modifier = Modifier.weight(1f)) {
                    val context = LocalContext.current
                    val prefs = remember(context) { context.getSharedPreferences("updates", 0) }
                    var beta by remember { mutableStateOf(prefs.getBoolean("beta", true)) }
                    Text("SynoConnect " + remember(context) {
                        context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty()
                    }, fontWeight = FontWeight.Medium)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("接收配对电脑提供的 Beta 更新", Modifier.weight(1f))
                        Switch(checked = beta, enabled = !state.updateBusy, onCheckedChange = {
                            beta = it
                            prefs.edit().putBoolean("beta", it).apply()
                        })
                    }
                    Text(
                        if (beta) "接收来自已配对电脑的 Beta 测试包；在线渠道仅检查正式版。"
                        else "仅检查公开正式版，跳过电脑端测试包。",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        "更新服务器：配对电脑自动配置（${state.lastPcIp ?: "待发现"}）",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            if (!state.updateStatusText.isNullOrBlank()) {
                Text(state.updateStatusText, fontSize = 12.sp, color = MaterialTheme.colorScheme.primary)
            }
            if (state.updateBusy) {
                val p = state.updateProgress
                if (p != null) {
                    LinearProgressIndicator(progress = { p }, modifier = Modifier.fillMaxWidth())
                } else {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
            }
            Button(
                onClick = onCheckAppUpdate,
                enabled = !state.updateBusy,
                modifier = Modifier.fillMaxWidth().height(44.dp),
                shape = RoundedCornerShape(14.dp)
            ) {
                Icon(Icons.Rounded.SystemUpdate, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text(if (state.updateBusy) "正在检查 / 下载…" else "检查更新")
            }
            SectionTitle("自定义底部菜单栏")
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                dockTabOrder.forEachIndexed { idx, tab ->
                    val lockedVisible = tab == AppTab.Home || tab == AppTab.Settings
                    val isVisible = lockedVisible || tab !in dockHiddenTabs
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Checkbox(
                            checked = isVisible,
                            enabled = !lockedVisible,
                            onCheckedChange = { checked ->
                                val nextHidden = if (checked) dockHiddenTabs - tab else dockHiddenTabs + tab
                                onUpdateDockPrefs(dockTabOrder, nextHidden)
                            }
                        )
                        Text(tab.label, modifier = Modifier.weight(1f), fontSize = 14.sp)
                        IconButton(
                            enabled = idx > 0,
                            onClick = {
                                if (idx <= 0) return@IconButton
                                val next = dockTabOrder.toMutableList()
                                val tmp = next[idx - 1]
                                next[idx - 1] = next[idx]
                                next[idx] = tmp
                                onUpdateDockPrefs(next, dockHiddenTabs)
                            }
                        ) { Text("↑") }
                        IconButton(
                            enabled = idx < dockTabOrder.lastIndex,
                            onClick = {
                                if (idx >= dockTabOrder.lastIndex) return@IconButton
                                val next = dockTabOrder.toMutableList()
                                val tmp = next[idx + 1]
                                next[idx + 1] = next[idx]
                                next[idx] = tmp
                                onUpdateDockPrefs(next, dockHiddenTabs)
                            }
                        ) { Text("↓") }
                    }
                }
                TextButton(onClick = {
                    onUpdateDockPrefs(AppTab.entries, emptySet())
                }) {
                    Text("恢复默认菜单顺序")
                }
            }

            OutlinedButton(
                onClick = onShowOnboarding,
                modifier = Modifier.fillMaxWidth().height(42.dp),
                shape = RoundedCornerShape(14.dp)
            ) {
                Icon(Icons.Rounded.School, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("查看新手教程")
            }
            var showAboutDialog by remember { mutableStateOf(false) }
            OutlinedButton(
                onClick = { showAboutDialog = true },
                modifier = Modifier.fillMaxWidth().height(42.dp),
                shape = RoundedCornerShape(14.dp)
            ) {
                Icon(Icons.Rounded.Info, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("关于应用与版本信息")
            }
            if (showAboutDialog) {
                val appCtx = LocalContext.current
                val verText = remember(appCtx) {
                    runCatching {
                        val pi = appCtx.packageManager.getPackageInfo(appCtx.packageName, 0)
                        val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pi.longVersionCode else @Suppress("DEPRECATION") pi.versionCode.toLong()
                        "v${pi.versionName ?: "3.34"} (Build $code)"
                    }.getOrDefault("v3.34")
                }
                AlertDialog(
                    onDismissRequest = { showAboutDialog = false },
                    title = { Text("关于 SynoConnect", fontWeight = FontWeight.Bold) },
                    text = {
                        Column(
                            modifier = Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text("版本：$verText · MITNC-1.1", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                            Text(
                                "Windows ↔ Android 跨平台近场感知与设备互联套件：支持靠近自动解锁/锁屏、双向剪贴板、通知镜像、文件互传与投屏反控。",
                                fontSize = 13.sp
                            )
                            Text("作者与贡献者：Xavier-yvxi 及开源社区贡献者", fontSize = 12.5.sp)
                            Text(
                                "隐私说明：所有密钥、剪贴板与文件均在本地局域网/蓝牙点对点加密传输，无任何后台收集服务器。",
                                fontSize = 12.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                "开源致谢：AndroidX / Jetpack Compose / ZXing Android Embedded (Apache-2.0)",
                                fontSize = 12.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            OutlinedButton(onClick = {
                                showAboutDialog = false
                                onShowCompleteGuide()
                            }) {
                                Text("完整功能教程")
                            }
                        }
                    },
                    confirmButton = {
                        TextButton(onClick = {
                            runCatching {
                                appCtx.startActivity(
                                    Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/Xavier-yvxi/SynoConnect"))
                                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                )
                            }
                        }) { Text("打开 GitHub") }
                    },
                    dismissButton = {
                        TextButton(onClick = { showAboutDialog = false }) { Text("关闭") }
                    }
                )
            }
        }
    }
}

@Composable
private fun SynoShareSection() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var visState by remember { mutableStateOf(SynoShareManager.getVisibility(ctx)) }
    var scanning by remember { mutableStateOf(false) }
    var peers by remember { mutableStateOf<List<SynoSharePeer>>(emptyList()) }
    var shareTip by remember { mutableStateOf<String?>(null) }
    var targetPeer by remember { mutableStateOf<SynoSharePeer?>(null) }

    val pickFileLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val peer = targetPeer
        if (uri == null || peer == null) return@rememberLauncherForActivityResult
        var fileName = "shared_file.bin"
        var fileSize = 0L
        ctx.contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME, android.provider.OpenableColumns.SIZE), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val nIdx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME)
                val sIdx = c.getColumnIndex(android.provider.OpenableColumns.SIZE)
                if (nIdx >= 0) fileName = c.getString(nIdx) ?: fileName
                if (sIdx >= 0) fileSize = c.getLong(sIdx)
            }
        }
        shareTip = "正在等待 ${peer.deviceName} 确认接收 $fileName…"
        scope.launch(Dispatchers.IO) {
            val (_, msg) = SynoShareManager.sendUri(ctx, peer, uri, fileName, fileSize)
            withContext(Dispatchers.Main) { shareTip = msg }
        }
    }

    LaunchedEffect(visState.first) {
        while (visState.first == ShareVisibility.EVERYONE_10MIN) {
            delay(1000)
            visState = SynoShareManager.getVisibility(ctx)
        }
    }

    DisposableEffect(Unit) {
        SynoShareManager.onVisibilityChanged = {
            android.os.Handler(android.os.Looper.getMainLooper()).post {
                visState = SynoShareManager.getVisibility(ctx)
            }
        }
        onDispose { SynoShareManager.onVisibilityChanged = null }
    }

    SectionTitle("Syno互传（附近跨设备互传）")
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                "同一局域网内任意安装 SynoConnect 的设备均可互传文件；默认仅对自己设备可见，状态栏快捷磁贴也可一键切换。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ShareVisibility.entries.forEach { mode ->
                    val selected = visState.first == mode
                    FilterChip(
                        selected = selected,
                        onClick = {
                            SynoShareManager.setVisibility(ctx, mode)
                            visState = SynoShareManager.getVisibility(ctx)
                        },
                        label = {
                            Text(
                                when (mode) {
                                    ShareVisibility.SELF_ONLY -> "仅自己"
                                    ShareVisibility.EVERYONE_10MIN -> if (selected && visState.second > 0) {
                                        "所有人 ${visState.second / 60}:${"%02d".format(visState.second % 60)}"
                                    } else {
                                        "所有人10分"
                                    }
                                    ShareVisibility.OFF -> "关闭"
                                },
                                maxLines = 1
                            )
                        }
                    )
                }
            }
            Button(
                onClick = {
                    if (scanning) return@Button
                    val curMode = SynoShareManager.getVisibility(ctx).first
                    if (curMode == ShareVisibility.OFF) {
                        peers = emptyList()
                        shareTip = "Syno互传已关闭，请先切换为「仅自己」或「所有人10分」"
                        return@Button
                    }
                    if (curMode == ShareVisibility.SELF_ONLY) {
                        scanning = true
                        shareTip = "当前为「仅自己」，正在查找已配对的自有设备（不扫描陌生人）…"
                        scope.launch(Dispatchers.IO) {
                            val ownIp = KeyVault.resolvePcIp(ctx) ?: KeyVault.discoverPcIpThrottled(ctx)
                            val ownList = if (!ownIp.isNullOrBlank()) {
                                listOf(
                                    SynoSharePeer(
                                        deviceId = "self-pc",
                                        deviceName = "我的设备 · 已配对电脑",
                                        platform = "我的电脑",
                                        ip = ownIp,
                                        port = InterconnectClient.DEFAULT_PORT,
                                    )
                                )
                            } else {
                                emptyList()
                            }
                            withContext(Dispatchers.Main) {
                                peers = ownList
                                scanning = false
                                shareTip = if (ownList.isEmpty()) "未发现已配对的在线电脑" else "已找到 ${ownList.size} 台自有设备"
                            }
                        }
                        return@Button
                    }
                    scanning = true
                    shareTip = "正在扫描开启「所有人可见」的附近设备…"
                    scope.launch(Dispatchers.IO) {
                        val found = SynoShareManager.discoverPeers(ctx)
                        withContext(Dispatchers.Main) {
                            peers = found
                            scanning = false
                            shareTip = if (found.isEmpty()) "未发现开启「所有人可见」的附近设备" else "发现 ${found.size} 台设备"
                        }
                    }
                },
                enabled = !scanning,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(if (scanning) "正在扫描…" else "扫描附近设备")
            }
            peers.forEach { peer ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(peer.deviceName, fontWeight = FontWeight.Medium)
                        val detail = listOfNotNull(
                            peer.platform.takeIf { it.isNotBlank() },
                            peer.transport.takeIf { it.isNotBlank() },
                            peer.ip.takeIf { it.isNotBlank() },
                        ).joinToString(" · ")
                        Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    FilledTonalButton(onClick = {
                        if (peer.deviceId == "self-pc") {
                            shareTip = "请使用上方「发文件到电脑」或系统分享直接传输至已配对电脑"
                        } else {
                            targetPeer = peer
                            pickFileLauncher.launch(arrayOf("*/*"))
                        }
                    }) {
                        Text("发文件")
                    }
                }
            }
            if (!shareTip.isNullOrBlank()) {
                Text(shareTip!!, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
            }
        }
    }
}

@Composable
private fun SynoTouchpadAndExtrasSection(pcHost: String?) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var macInput by remember { mutableStateOf(with(KeyVault) { ctx.pcMacAddress } ?: "") }
    var screenshotSync by remember { mutableStateOf(with(KeyVault) { ctx.autoSyncScreenshots }) }
    var callDucking by remember { mutableStateOf(with(KeyVault) { ctx.callDuckingEnabled }) }
    var statusTip by remember { mutableStateOf<String?>(null) }
    data class TouchpadInput(
        val kind: String,
        var dx: Float = 0f,
        var dy: Float = 0f,
        val delta: Int = 0,
        val button: String? = null,
        val action: String? = null,
    )
    val moveLock = remember(pcHost) { Any() }
    var pendingDx by remember(pcHost) { mutableStateOf(0f) }
    var pendingDy by remember(pcHost) { mutableStateOf(0f) }
    val moveReady = remember(pcHost) { Channel<Unit>(Channel.CONFLATED) }
    val cmdChannel = remember(pcHost) { Channel<TouchpadInput>(capacity = 32) }
    val scrollReady = remember(pcHost) { Channel<Unit>(Channel.CONFLATED) }
    data class ScrollBatch(val delta: Int, val updatedAt: Long, val gestureId: Long?)
    val pendingScroll = remember(pcHost) { java.util.concurrent.atomic.AtomicReference<ScrollBatch?>() }
    val activeScrollGesture = remember(pcHost) { java.util.concurrent.atomic.AtomicLong(0) }
    val scrollGestureSequence = remember(pcHost) { java.util.concurrent.atomic.AtomicLong(0) }
    fun endScrollGesture() {
        activeScrollGesture.set(0)
        pendingScroll.updateAndGet { if (it?.gestureId != null) null else it }
    }
    val udpSessionId = remember(pcHost) { java.security.SecureRandom().nextInt() }
    val udpSeq = remember(pcHost) { java.util.concurrent.atomic.AtomicLong(0L) }
    var permTick by remember { mutableIntStateOf(0) }

    val mediaPerm = if (Build.VERSION.SDK_INT >= 33) {
        Manifest.permission.READ_MEDIA_IMAGES
    } else {
        Manifest.permission.READ_EXTERNAL_STORAGE
    }
    val hasMediaPerm = remember(permTick) {
        ContextCompat.checkSelfPermission(ctx, mediaPerm) == PackageManager.PERMISSION_GRANTED
    }
    val hasPhonePerm = remember(permTick) {
        ContextCompat.checkSelfPermission(ctx, Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED
    }

    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) {
        permTick++
    }

    DisposableEffect(ctx) {
        val lifecycle = (ctx as? ComponentActivity)?.lifecycle
        val observer = androidx.lifecycle.LifecycleEventObserver { _, event ->
            if (event == androidx.lifecycle.Lifecycle.Event.ON_RESUME) permTick++
        }
        lifecycle?.addObserver(observer)
        onDispose { lifecycle?.removeObserver(observer) }
    }

    LaunchedEffect(ctx, pcHost, moveReady) {
        var remainderX = 0f
        var remainderY = 0f
        for (signal in moveReady) {
            while (true) {
                val (rawDx, rawDy) = synchronized(moveLock) {
                    val x = pendingDx
                    val y = pendingDy
                    pendingDx = 0f
                    pendingDy = 0f
                    x to y
                }
                if (rawDx == 0f && rawDy == 0f) break
                val host = KeyVault.resolvePcIp(ctx) ?: pcHost
                if (host.isNullOrBlank()) {
                    statusTip = "未发现已配对电脑 IP"
                    remainderX = 0f
                    remainderY = 0f
                    break
                }
                val dx = (rawDx + remainderX).roundToInt()
                val dy = (rawDy + remainderY).roundToInt()
                remainderX += rawDx - dx
                remainderY += rawDy - dy
                if (dx != 0 || dy != 0) {
                    val seq = udpSeq.incrementAndGet()
                    val udpOk = withContext(Dispatchers.IO) {
                        InterconnectClient.sendRemoteMoveUdp(ctx, host, udpSessionId, seq, dx, dy)
                    }
                    if (!udpOk) {
                        val res = withContext(Dispatchers.IO) {
                            InterconnectClient.sendRemoteInput(ctx, host, "move", dx, dy)
                        }
                        if (!res.ok) {
                            statusTip = "触控板连接 $host 失败：${res.message ?: "电脑未响应"}"
                            remainderX = 0f
                            remainderY = 0f
                            break
                        }
                    }
                }
            }
        }
    }

    LaunchedEffect(ctx, pcHost, cmdChannel) {
        for (input in cmdChannel) {
            val host = KeyVault.resolvePcIp(ctx) ?: pcHost
            if (host.isNullOrBlank()) {
                statusTip = "未发现已配对电脑 IP"
                continue
            }
            val res = withContext(Dispatchers.IO) {
                InterconnectClient.sendRemoteInput(ctx, host, input.kind, 0, 0, input.delta, input.button, input.action)
            }
            if (!res.ok) {
                statusTip = "触控板连接 $host 失败：${res.message ?: "电脑未响应"}"
            }
        }
    }

    LaunchedEffect(ctx, pcHost, scrollReady) {
        for (signal in scrollReady) {
            val batch = pendingScroll.getAndSet(null) ?: continue
            val host = KeyVault.resolvePcIp(ctx) ?: pcHost
            if (host.isNullOrBlank()) {
                statusTip = "未发现已配对电脑 IP"
                continue
            }
            val result = withContext(Dispatchers.IO) {
                val fresh = {
                    if (batch.gestureId != null) batch.gestureId == activeScrollGesture.get()
                    else android.os.SystemClock.elapsedRealtime() - batch.updatedAt <= 300
                }
                if (!fresh()) null
                else InterconnectClient.sendRemoteInput(ctx, host, "scroll", delta = batch.delta, shouldSend = fresh)
                    .takeUnless { it.message == "输入已过期" }
            }
            if (result != null && !result.ok) {
                statusTip = "滚动发送失败：${result.message ?: "电脑未响应"}"
            }
        }
    }

    fun sendRemote(kind: String, dx: Float = 0f, dy: Float = 0f, delta: Int = 0, button: String? = null, action: String? = null, scrollGesture: Boolean = false) {
        if (kind == "move") {
            synchronized(moveLock) {
                pendingDx += dx
                pendingDy += dy
            }
            moveReady.trySend(Unit)
            return
        }
        if (kind == "scroll") {
            val now = android.os.SystemClock.elapsedRealtime()
            val gestureId = if (scrollGesture) activeScrollGesture.get().takeIf { it != 0L } ?: return else null
            pendingScroll.updateAndGet { previous ->
                val carry = if (previous != null && (previous.delta > 0) == (delta > 0) &&
                    previous.gestureId == gestureId && (gestureId != null || now - previous.updatedAt <= 300)) previous.delta else 0
                ScrollBatch((carry + delta).coerceIn(-480, 480), now, gestureId)
            }
            scrollReady.trySend(Unit)
            return
        }
        if (cmdChannel.trySend(TouchpadInput(kind, 0f, 0f, delta, button, action)).isFailure) {
            statusTip = "触控板连接繁忙，请稍后重试"
        }
    }

    var fullScreenTouchpad by rememberSaveable { mutableStateOf(false) }
    var previousTouchpadOrientation by rememberSaveable { mutableIntStateOf(android.content.pm.ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED) }
    val touchpadActivity = ctx as? android.app.Activity

    SectionTitle("无线触控板 & 快捷宏")
    Card(
        modifier = Modifier.guideAnchor("pad").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(
                onClick = {
                    previousTouchpadOrientation = touchpadActivity?.requestedOrientation
                        ?: android.content.pm.ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
                    fullScreenTouchpad = true
                },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp)
            ) {
                Text("进入全屏触控板（仿电脑触控板）")
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(148.dp)
                    .clip(RoundedCornerShape(16.dp))
                    .background(MaterialTheme.colorScheme.surfaceContainerHighest)
                    .pointerInput(cmdChannel) {
                        detectTapGestures(
                            onTap = { sendRemote("click", button = "left") },
                            onLongPress = { sendRemote("click", button = "right") }
                        )
                    }
                    .pointerInput(moveReady) {
                        detectDragGestures { change, dragAmount ->
                            change.consume()
                            sendRemote("move", dx = dragAmount.x * 1.4f, dy = dragAmount.y * 1.4f)
                        }
                    },
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "滑动控制电脑鼠标 · 轻触左键 · 长按右键",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(onClick = { sendRemote("click", button = "left") }, modifier = Modifier.weight(1f)) {
                    Text("左键")
                }
                FilledTonalButton(onClick = { sendRemote("click", button = "right") }, modifier = Modifier.weight(1f)) {
                    Text("右键")
                }
                FilledTonalButton(onClick = { sendRemote("scroll", delta = 240) }, modifier = Modifier.weight(0.8f)) {
                    Text("上滚")
                }
                FilledTonalButton(onClick = { sendRemote("scroll", delta = -240) }, modifier = Modifier.weight(0.8f)) {
                    Text("下滚")
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(onClick = { sendRemote("action", action = "screenshot") }, modifier = Modifier.weight(1f)) {
                    Text("截图", maxLines = 1)
                }
                FilledTonalButton(onClick = { sendRemote("action", action = "task_mgr") }, modifier = Modifier.weight(1f)) {
                    Text("任务管理器", maxLines = 1)
                }
                FilledTonalButton(onClick = { sendRemote("action", action = "desktop") }, modifier = Modifier.weight(1f)) {
                    Text("桌面", maxLines = 1)
                }
                FilledTonalButton(onClick = { sendRemote("action", action = "lock") }, modifier = Modifier.weight(1f)) {
                    Text("锁屏", maxLines = 1)
                }
            }
        }
    }

    SectionTitle("查找电脑 & 远程开机 (WoL)")
    Card(
        modifier = Modifier.guideAnchor("wake").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedTextField(
                value = macInput,
                onValueChange = { v ->
                    macInput = v
                    with(KeyVault) { ctx.pcMacAddress = v }
                },
                label = { Text("电脑网卡 MAC 地址（检查更新时自动获取）") },
                placeholder = { Text("AA:BB:CC:DD:EE:FF") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(
                    onClick = {
                        val host = pcHost ?: KeyVault.resolvePcIp(ctx)
                        if (host.isNullOrBlank()) {
                            statusTip = "未发现电脑 IP"
                        } else {
                            scope.launch(Dispatchers.IO) {
                                val res = InterconnectClient.findPc(ctx, host)
                                withContext(Dispatchers.Main) {
                                    statusTip = if (res.ok) "已向电脑发送查找响铃提示" else "查找失败: ${res.message}"
                                }
                            }
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("查找电脑（响铃）")
                }
                Button(
                    onClick = {
                        val mac = macInput.trim()
                        if (mac.isEmpty()) {
                            statusTip = "请先填写电脑 MAC 地址"
                        } else {
                            scope.launch(Dispatchers.IO) {
                                val r = InterconnectClient.sendWakeOnLan(mac, pcHost ?: KeyVault.resolvePcIp(ctx))
                                withContext(Dispatchers.Main) {
                                    statusTip = r.fold(onSuccess = { it }, onFailure = { "唤醒失败: ${it.message}" })
                                }
                            }
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("远程开机 (WoL)")
                }
            }
            if (!statusTip.isNullOrBlank()) {
                Text(
                    text = statusTip!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }
        }
    }

    if (fullScreenTouchpad) {
        DisposableEffect(touchpadActivity, previousTouchpadOrientation) {
            touchpadActivity?.requestedOrientation = android.content.pm.ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
            onDispose {
                if (touchpadActivity?.isChangingConfigurations == false)
                    touchpadActivity.requestedOrientation = previousTouchpadOrientation
            }
        }
        androidx.compose.ui.window.Dialog(
            onDismissRequest = { fullScreenTouchpad = false },
            properties = androidx.compose.ui.window.DialogProperties(
                usePlatformDefaultWidth = false,
                decorFitsSystemWindows = false,
            ),
        ) {
            val dialogView = androidx.compose.ui.platform.LocalView.current
            val touchpadWindow = (dialogView.parent as? androidx.compose.ui.window.DialogWindowProvider)?.window
            SideEffect {
                touchpadWindow?.let { window ->
                    window.setLayout(android.view.ViewGroup.LayoutParams.MATCH_PARENT, android.view.ViewGroup.LayoutParams.MATCH_PARENT)
                    if (android.os.Build.VERSION.SDK_INT >= 28) {
                        window.attributes = window.attributes.apply {
                            layoutInDisplayCutoutMode = android.view.WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
                        }
                    }
                    androidx.core.view.WindowInsetsControllerCompat(window, dialogView).apply {
                        systemBarsBehavior = androidx.core.view.WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
                        hide(androidx.core.view.WindowInsetsCompat.Type.systemBars())
                    }
                }
            }
            var drawerExpanded by rememberSaveable { mutableStateOf(false) }
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(MaterialTheme.colorScheme.surface)
            ) {
                // 全屏仿笔记本触控板手势区：单指移动/轻触左键、双指轻触右键/双指上下滑动滚轮
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(MaterialTheme.colorScheme.surfaceContainerLowest)
                        .pointerInput(Unit) {
                            awaitEachGesture {
                                val firstDown = awaitFirstDown(requireUnconsumed = false)
                                val downTime = System.currentTimeMillis()
                                var maxPointers = 1
                                var totalMove = 0f
                                var scrollAccum = 0f
                                var didScroll = false
                                endScrollGesture()
                                try {
                                val prevPositions = mutableMapOf(firstDown.id to firstDown.position)

                                while (true) {
                                    val event = awaitPointerEvent()
                                    val active = event.changes.filter { it.pressed }
                                    if (active.size > maxPointers) maxPointers = active.size
                                    if (active.isEmpty()) break
                                    if (active.size < 2 && activeScrollGesture.get() != 0L) endScrollGesture()

                                    if (active.size == 1) {
                                        val c = active[0]
                                        val prev = prevPositions[c.id]
                                        if (prev != null) {
                                            val dx = c.position.x - prev.x
                                            val dy = c.position.y - prev.y
                                            totalMove += kotlin.math.hypot(dx.toDouble(), dy.toDouble()).toFloat()
                                            if (maxPointers == 1 && (dx != 0f || dy != 0f)) {
                                                sendRemote("move", dx = dx * 1.6f, dy = dy * 1.6f)
                                            }
                                        }
                                        prevPositions[c.id] = c.position
                                    } else if (active.size >= 2) {
                                        var sumDy = 0f
                                        var cnt = 0
                                        for (c in active) {
                                            val prev = prevPositions[c.id]
                                            if (prev != null) {
                                                val dx = c.position.x - prev.x
                                                val dy = c.position.y - prev.y
                                                totalMove += kotlin.math.hypot(dx.toDouble(), dy.toDouble()).toFloat()
                                                sumDy += dy
                                                cnt++
                                            }
                                            prevPositions[c.id] = c.position
                                        }
                                        if (cnt > 0) {
                                            scrollAccum += sumDy / cnt
                                            val step = (scrollAccum * 2.5f).roundToInt()
                                            if (kotlin.math.abs(step) >= 22) {
                                                if (activeScrollGesture.get() == 0L)
                                                    activeScrollGesture.set(scrollGestureSequence.incrementAndGet())
                                                sendRemote("scroll", delta = -step, scrollGesture = true)
                                                scrollAccum -= step / 2.5f
                                                didScroll = true
                                            }
                                        }
                                    }
                                    event.changes.forEach { it.consume() }
                                }

                                } finally { endScrollGesture() }
                                val duration = System.currentTimeMillis() - downTime
                                if (!didScroll && duration < 280L && totalMove < 22f) {
                                    if (maxPointers >= 2) {
                                        sendRemote("click", button = "right")
                                    } else {
                                        sendRemote("click", button = "left")
                                    }
                                }
                            }
                        }
                ) {
                    Text(
                        text = "单指滑动控制鼠标 · 单指轻触左键\n双指轻触右键 · 双指上下滑动滚轮",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                        modifier = Modifier
                            .align(Alignment.TopStart)
                            .displayCutoutPadding()
                            .padding(16.dp)
                    )
                }

                TextButton(onClick = { fullScreenTouchpad = false }, modifier = Modifier.align(Alignment.TopEnd).displayCutoutPadding()) {
                    Text("退出全屏")
                }

                // 右侧可缩起/展开的功能区
                Row(
                    modifier = Modifier
                        .align(Alignment.CenterEnd)
                        .displayCutoutPadding()
                        .padding(end = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        onClick = { drawerExpanded = !drawerExpanded },
                        shape = RoundedCornerShape(topStart = 14.dp, bottomStart = 14.dp, topEnd = 6.dp, bottomEnd = 6.dp),
                        color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.92f),
                        shadowElevation = 4.dp
                    ) {
                        Text(
                            text = if (drawerExpanded) "›\n收\n起" else "‹\n展\n开",
                            fontSize = 11.sp,
                            lineHeight = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 14.dp)
                        )
                    }
                    AnimatedVisibility(visible = drawerExpanded) {
                        Surface(
                            shape = RoundedCornerShape(18.dp),
                            color = MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.95f),
                            shadowElevation = 6.dp,
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
                        ) {
                            Column(
                                modifier = Modifier
                                    .width(96.dp)
                                    .verticalScroll(rememberScrollState())
                                    .padding(8.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                FilledTonalButton(onClick = { sendRemote("click", button = "left") }, modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) {
                                    Text("左键", fontSize = 12.sp, maxLines = 1)
                                }
                                FilledTonalButton(onClick = { sendRemote("click", button = "right") }, modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) {
                                    Text("右键", fontSize = 12.sp, maxLines = 1)
                                }
                                FilledTonalButton(onClick = { sendRemote("scroll", delta = 240) }, modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) {
                                    Text("上滚", fontSize = 12.sp, maxLines = 1)
                                }
                                FilledTonalButton(onClick = { sendRemote("scroll", delta = -240) }, modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) {
                                    Text("下滚", fontSize = 12.sp, maxLines = 1)
                                }
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                FilledTonalButton(onClick = { sendRemote("action", action = "screenshot") }, modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) {
                                    Text("截图", fontSize = 12.sp, maxLines = 1)
                                }
                                FilledTonalButton(onClick = { sendRemote("action", action = "task_mgr") }, modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) {
                                    Text("任务", fontSize = 12.sp, maxLines = 1)
                                }
                                FilledTonalButton(onClick = { sendRemote("action", action = "play_pause") }, modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) {
                                    Text("播放", fontSize = 12.sp, maxLines = 1)
                                }
                                FilledTonalButton(onClick = { sendRemote("action", action = "vol_up") }, modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) {
                                    Text("音量+", fontSize = 12.sp, maxLines = 1)
                                }
                                FilledTonalButton(onClick = { sendRemote("action", action = "vol_down") }, modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) {
                                    Text("音量-", fontSize = 12.sp, maxLines = 1)
                                }
                                FilledTonalButton(onClick = { sendRemote("action", action = "vol_mute") }, modifier = Modifier.fillMaxWidth(), contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp)) {
                                    Text("静音", fontSize = 12.sp, maxLines = 1)
                                }
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                                Button(
                                    onClick = { fullScreenTouchpad = false },
                                    modifier = Modifier.fillMaxWidth(),
                                    contentPadding = PaddingValues(horizontal = 4.dp, vertical = 6.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                                ) {
                                    Text("退出", fontSize = 12.sp, maxLines = 1)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    SectionTitle("自动协同规则")
    Card(
        modifier = Modifier.guideAnchor("auto").fillMaxWidth(),
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer)
    ) {
        Column {
            SwitchRow(
                icon = Icons.Rounded.Screenshot,
                title = "截屏自动同步到电脑剪贴板",
                subtitle = if (screenshotSync && !hasMediaPerm) {
                    "尚未授予图片读取权限，点击此处立即授权启用"
                } else {
                    "检测到新截屏时自动发送给电脑，直接在电脑 Ctrl+V 粘贴"
                },
                checked = screenshotSync && hasMediaPerm,
                onCheckedChange = { enabled ->
                    if (enabled) {
                        screenshotSync = true
                        with(KeyVault) { ctx.autoSyncScreenshots = true }
                        if (!hasMediaPerm) permLauncher.launch(arrayOf(mediaPerm))
                    } else {
                        screenshotSync = false
                        with(KeyVault) { ctx.autoSyncScreenshots = false }
                    }
                }
            )
            HorizontalDivider(modifier = Modifier.padding(horizontal = 16.dp), color = MaterialTheme.colorScheme.outlineVariant)
            SwitchRow(
                icon = Icons.Rounded.PhoneInTalk,
                title = "来电时自动压低电脑音量",
                subtitle = if (callDucking && !hasPhonePerm) {
                    "尚未授予通话状态权限，点击此处立即授权启用"
                } else {
                    "来电/通话期间自动调低电脑主音量，挂断后恢复"
                },
                checked = callDucking && hasPhonePerm,
                onCheckedChange = { enabled ->
                    if (enabled) {
                        callDucking = true
                        with(KeyVault) { ctx.callDuckingEnabled = true }
                        if (!hasPhonePerm) permLauncher.launch(arrayOf(Manifest.permission.READ_PHONE_STATE))
                    } else {
                        callDucking = false
                        with(KeyVault) { ctx.callDuckingEnabled = false }
                    }
                }
            )
        }
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(
        text = text,
        fontSize = 13.sp,
        fontWeight = FontWeight.Medium,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(start = 8.dp, top = 6.dp)
    )
}

@Composable
private fun SwitchRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth().clickable { onCheckedChange(!checked) }.padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        Column(modifier = Modifier.weight(1f)) {
            Text(title, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Text(subtitle, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun ActionRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    badgeOk: Boolean?,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth().clickable(onClick = onClick).padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
        Column(modifier = Modifier.weight(1f)) {
            Text(title, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Text(subtitle, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (badgeOk != null) {
            Box(
                modifier = Modifier
                    .size(10.dp)
                    .clip(CircleShape)
                    .background(if (badgeOk) Color(0xFF1E8E3E) else MaterialTheme.colorScheme.error)
            )
        }
        Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun ShareTargetPcDialog(
    title: String,
    subtitle: String,
    paired: Boolean,
    currentPcIp: String?,
    savedPcs: List<KeyVault.SavedPcProfile>,
    showTextModeChoice: Boolean,
    openAsUrl: Boolean,
    onToggleOpenAsUrl: (Boolean) -> Unit,
    onSelectPc: (KeyVault.SavedPcProfile?) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Rounded.Share, contentDescription = null) },
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = subtitle,
                    fontSize = 13.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                )
                if (!paired) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.errorContainer
                    ) {
                        Text(
                            text = "手机尚未与任何电脑配对，请先在「配对」页扫码绑定电脑。",
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                } else {
                    if (showTextModeChoice) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            FilterChip(
                                selected = !openAsUrl,
                                onClick = { onToggleOpenAsUrl(false) },
                                label = { Text("发到剪贴板", fontSize = 12.sp) },
                                modifier = Modifier.weight(1f)
                            )
                            FilterChip(
                                selected = openAsUrl,
                                onClick = { onToggleOpenAsUrl(true) },
                                label = { Text("浏览器打开", fontSize = 12.sp) },
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }

                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .clickable { onSelectPc(null) },
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.65f)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Icon(Icons.Rounded.Computer, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                            Column(modifier = Modifier.weight(1f)) {
                                Text("当前默认电脑", fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                                Text(
                                    currentPcIp ?: "自动发现（同一局域网）",
                                    fontSize = 12.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null)
                        }
                    }

                    savedPcs.forEach { pc ->
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .clickable { onSelectPc(pc) },
                            shape = RoundedCornerShape(14.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Icon(Icons.Rounded.Devices, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(pc.name, fontWeight = FontWeight.Medium, fontSize = 14.sp)
                                    Text(
                                        pc.ip ?: "自动发现",
                                        fontSize = 12.sp,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}
