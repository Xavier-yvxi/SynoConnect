package com.btproximity

import android.app.Notification
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import androidx.core.app.NotificationManagerCompat
import com.btproximity.KeyVault.lastPcIp
import com.btproximity.KeyVault.manualPcIp
import com.btproximity.KeyVault.notificationMirrorEnabled
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * 手机通知镜像服务：将第三方应用通知加密转发到电脑端 SynoConnect 显示。
 * - 监听 onListenerConnected / onListenerDisconnected，断连及更新后自动 requestRebind；
 * - 完整提取普通文本、BigText、InboxLines、MessagingStyle 与 tickerText；
 * - 仅对已成功发送或正在发送中的通知去重，避免网络抖动误杀重试；
 * - 支持多候选电脑 IP 回退、单次瞬断重试、有界队列防队头阻塞，并暴露实时状态供 UI 自检。
 */
class SynoNotificationService : NotificationListenerService() {

    private val sentDedup = ConcurrentHashMap<String, Long>()
    private val inFlight = ConcurrentHashMap.newKeySet<String>()

    // 队列满时丢弃最旧的任务；被丢弃任务的去重键必须同时从 inFlight 移除，
    // 否则（原 DiscardOldestPolicy）该键永远留在 inFlight 中，同一内容的通知在服务存活期间被永久静默。
    private val executor = ThreadPoolExecutor(
        1,
        1,
        0L,
        TimeUnit.MILLISECONDS,
        ArrayBlockingQueue(32),
        { r -> Thread(r, "syno-notif-push").apply { isDaemon = true } },
        DropOldestReleasingPolicy { dropped ->
            (dropped as? KeyedTask)?.let { inFlight.remove(it.key) }
        },
    )

    override fun onListenerConnected() {
        super.onListenerConnected()
        isConnected = true
        Log.i(TAG, "通知监听服务已连接")
        notifyStatusChanged()
    }

    override fun onListenerDisconnected() {
        isConnected = false
        Log.w(TAG, "通知监听服务已断开，请求系统重新绑定")
        notifyStatusChanged()
        try {
            requestRebind(ComponentName(this, SynoNotificationService::class.java))
        } catch (e: Exception) {
            Log.w(TAG, "requestRebind 失败: ${e.message}")
        }
        super.onListenerDisconnected()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val item = sbn ?: return
        if (!notificationMirrorEnabled) return
        if (item.packageName == packageName) return
        val n = item.notification ?: return
        val ongoingMask = Notification.FLAG_ONGOING_EVENT or Notification.FLAG_FOREGROUND_SERVICE
        if ((n.flags and ongoingMask) != 0) return

        val (title, text) = extractTitleAndText(n)
        if (title.isEmpty() && text.isEmpty()) return
        if ((n.flags and Notification.FLAG_GROUP_SUMMARY) != 0 && text.isEmpty()) return

        val dedup = "${item.packageName}|$title|$text"
        val now = System.currentTimeMillis()
        val prevSent = sentDedup[dedup]
        if (prevSent != null && now - prevSent < DEDUP_WINDOW_MS) return
        if (!inFlight.add(dedup)) return

        if (sentDedup.size > 100) {
            val cutoff = now - DEDUP_WINDOW_MS * 4
            sentDedup.entries.removeIf { it.value < cutoff }
        }

        val appName = try {
            val ai = packageManager.getApplicationInfo(item.packageName, 0)
            packageManager.getApplicationLabel(ai).toString()
        } catch (_: Exception) {
            item.packageName
        }

        val appCtx = applicationContext
        val pkgName = item.packageName
        val postTime = item.postTime
        val notifKey = item.key
        n.contentIntent?.let { pi -> cacheNotificationIntent(notifKey, pi) }
        val iconPng = loadAppIconPng(appCtx, pkgName, n)
        val enqueuedAt = now
        try {
            executor.execute(KeyedTask(dedup) body@{
                try {
                    if (System.currentTimeMillis() - enqueuedAt > MAX_QUEUE_AGE_MS) {
                        Log.w(TAG, "丢弃积压超时通知: $appName")
                        return@body
                    }
                    val (ok, _) = pushWithFallback(
                        context = appCtx,
                        packageName = pkgName,
                        appName = appName,
                        title = title,
                        text = text,
                        timestampMs = postTime,
                        notifKey = notifKey,
                        iconPng = iconPng,
                    )
                    if (ok) {
                        sentDedup[dedup] = System.currentTimeMillis()
                    }
                } finally {
                    inFlight.remove(dedup)
                }
            })
        } catch (_: RejectedExecutionException) {
            inFlight.remove(dedup)
        }
    }

    override fun onDestroy() {
        isConnected = false
        executor.shutdownNow()
        notifyStatusChanged()
        super.onDestroy()
    }

    companion object {
        const val TAG = "SynoNotif"
        private const val DEDUP_WINDOW_MS = 2500L
        private const val MAX_QUEUE_AGE_MS = 20_000L
        private const val INTENT_TTL_MS = 30 * 60_000L
        private val pendingIntents = java.util.concurrent.ConcurrentHashMap<String, Pair<android.app.PendingIntent, Long>>()
        private val appIconPngCache = java.util.concurrent.ConcurrentHashMap<String, ByteArray>()

        private fun cacheNotificationIntent(key: String, pi: android.app.PendingIntent) {
            val now = System.currentTimeMillis()
            if (pendingIntents.size > 64) {
                val cutoff = now - INTENT_TTL_MS
                pendingIntents.entries.removeIf { it.value.second < cutoff }
                while (pendingIntents.size > 64) {
                    val oldest = pendingIntents.entries.minByOrNull { it.value.second }?.key ?: break
                    pendingIntents.remove(oldest)
                }
            }
            pendingIntents[key] = pi to now
        }

        private fun loadAppIconPng(context: Context, packageName: String, notification: Notification? = null): ByteArray? {
            appIconPngCache[packageName]?.let { return it }
            return try {
                val drawable = try {
                    context.packageManager.getApplicationIcon(packageName)
                } catch (_: Exception) {
                    notification?.getLargeIcon()?.loadDrawable(context)
                        ?: notification?.smallIcon?.loadDrawable(context)
                } ?: return null
                val size = 72
                val bmp = android.graphics.Bitmap.createBitmap(size, size, android.graphics.Bitmap.Config.ARGB_8888)
                try {
                    val canvas = android.graphics.Canvas(bmp)
                    drawable.setBounds(0, 0, size, size)
                    drawable.draw(canvas)
                    val baos = java.io.ByteArrayOutputStream()
                    bmp.compress(android.graphics.Bitmap.CompressFormat.PNG, 90, baos)
                    val bytes = baos.toByteArray()
                    if (bytes.size in 8..49152) {
                        if (appIconPngCache.size > 64) appIconPngCache.clear()
                        appIconPngCache[packageName] = bytes
                        bytes
                    } else null
                } finally {
                    bmp.recycle()
                }
            } catch (_: Exception) {
                null
            }
        }

        /** 电脑端点击镜像通知后，在手机上打开对应通知页面（优先触发原 PendingIntent，失效时回退打开目标应用）。 */
        fun openNotificationByKey(context: Context, notifKey: String?, fallbackPkg: String?) {
            val appCtx = context.applicationContext
            if (!notifKey.isNullOrBlank()) {
                val entry = pendingIntents[notifKey]
                if (entry != null) {
                    try {
                        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                            val opts = android.app.ActivityOptions.makeBasic()
                                .setPendingIntentBackgroundActivityStartMode(
                                    android.app.ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED
                                )
                            entry.first.send(appCtx, 0, null, null, null, null, opts.toBundle())
                        } else {
                            entry.first.send()
                        }
                        Log.i(TAG, "已通过 PendingIntent 打开通知页面: $notifKey")
                        return
                    } catch (e: Exception) {
                        Log.w(TAG, "PendingIntent 触发失败，回退打开应用($fallbackPkg): ${e.javaClass.simpleName}")
                    }
                }
            }
            if (!fallbackPkg.isNullOrBlank()) {
                try {
                    val launch = appCtx.packageManager.getLaunchIntentForPackage(fallbackPkg)
                    if (launch != null) {
                        launch.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                        appCtx.startActivity(launch)
                        Log.i(TAG, "已回退启动应用: $fallbackPkg")
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "回退启动应用失败($fallbackPkg): ${e.javaClass.simpleName}")
                }
            }
        }

        @Volatile
        var isConnected: Boolean = false
            private set

        @Volatile
        var lastPushTimeMs: Long = 0L
            private set

        @Volatile
        var lastPushOk: Boolean? = null
            private set

        @Volatile
        var lastPushSummary: String = "暂无转发记录"
            private set

        @Volatile
        var onStatusChanged: (() -> Unit)? = null

        private val timeLock = Any()
        private val timeFormat = SimpleDateFormat("HH:mm:ss", Locale.getDefault())

        private fun nowTimeStr(): String = synchronized(timeLock) {
            timeFormat.format(Date())
        }

        private fun notifyStatusChanged() {
            try {
                onStatusChanged?.invoke()
            } catch (_: Exception) {
            }
        }

        private fun recordResult(ok: Boolean, summary: String) {
            lastPushTimeMs = System.currentTimeMillis()
            lastPushOk = ok
            lastPushSummary = summary
            notifyStatusChanged()
        }

        fun isListenerPermissionGranted(context: Context): Boolean {
            try {
                if (NotificationManagerCompat.getEnabledListenerPackages(context).contains(context.packageName)) {
                    return true
                }
            } catch (_: Exception) {
            }
            return try {
                val flat = Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners")
                    ?: return false
                val cn = ComponentName(context, SynoNotificationService::class.java)
                val full = cn.flattenToString()
                val short = cn.flattenToShortString()
                flat.split(':').any { entry ->
                    entry.equals(full, ignoreCase = true) || entry.equals(short, ignoreCase = true)
                }
            } catch (_: Exception) {
                false
            }
        }

        fun requestRebindIfEnabled(context: Context): Boolean {
            if (!isListenerPermissionGranted(context)) return false
            if (isConnected) return true
            return try {
                requestRebind(ComponentName(context, SynoNotificationService::class.java))
                true
            } catch (e: Exception) {
                Log.w(TAG, "requestRebindIfEnabled 失败: ${e.message}")
                false
            }
        }

        /**
         * 强制切换组件状态并请求重绑：解决 MIUI/HyperOS 或 APK 覆盖安装后通知监听服务假死未绑定的问题。
         */
        fun forceRebind(context: Context): Boolean {
            if (!isListenerPermissionGranted(context)) return false
            val appCtx = context.applicationContext
            val cn = ComponentName(appCtx, SynoNotificationService::class.java)
            return try {
                val pm = appCtx.packageManager
                pm.setComponentEnabledSetting(
                    cn,
                    PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                    PackageManager.DONT_KILL_APP,
                )
                pm.setComponentEnabledSetting(
                    cn,
                    PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                    PackageManager.DONT_KILL_APP,
                )
                requestRebind(cn)
                true
            } catch (e: Exception) {
                Log.w(TAG, "forceRebind 失败: ${e.message}")
                requestRebindIfEnabled(appCtx)
            }
        }

        fun pushWithFallback(
            context: Context,
            packageName: String,
            appName: String,
            title: String,
            text: String,
            timestampMs: Long,
            notifKey: String? = null,
            iconPng: ByteArray? = null,
        ): Pair<Boolean, String> {
            val appCtx = context.applicationContext
            val ts = nowTimeStr()
            if (!KeyVault.isPaired(appCtx)) {
                val msg = "[$ts] 跳过：尚未配对电脑"
                recordResult(false, msg)
                return false to msg
            }
            val hosts = KeyVault.resolveCandidatePcIps(appCtx)
            if (hosts.isEmpty()) {
                val msg = "[$ts] 跳过：未发现电脑 IP（请连接同一 Wi-Fi 或在首页设置电脑 IP）"
                recordResult(false, msg)
                return false to msg
            }

            var lastErr = "未知错误"
            var lastHost = hosts.first()
            for (host in hosts) {
                lastHost = host
                val maxAttempts = if (hosts.size == 1) 2 else 1
                for (attempt in 1..maxAttempts) {
                    val res = InterconnectClient.pushNotification(
                        context = appCtx,
                        host = host,
                        packageName = packageName,
                        appName = appName,
                        title = title,
                        text = text,
                        timestampMs = timestampMs,
                        notifKey = notifKey,
                        iconPng = iconPng,
                    )
                    if (res.ok) {
                        if (appCtx.manualPcIp.isNullOrBlank() && appCtx.lastPcIp != host) {
                            appCtx.lastPcIp = host
                        }
                        val okMsg = "[$ts] 已推送到 $host（$appName）"
                        recordResult(true, okMsg)
                        return true to okMsg
                    }
                    lastErr = res.message ?: "推送失败"
                    // 身份校验/拒收错误无需重试同一目标
                    if (lastErr.contains("验证失败") || lastErr.contains("拒绝")) {
                        break
                    }
                    if (attempt < maxAttempts) {
                        try {
                            Thread.sleep(600L)
                        } catch (_: InterruptedException) {
                            Thread.currentThread().interrupt()
                            break
                        }
                    }
                }
            }

            val failMsg = "[$ts] 推送到 $lastHost 失败：$lastErr"
            Log.w(TAG, failMsg)
            recordResult(false, failMsg)
            return false to failMsg
        }

        fun sendTestNotification(context: Context, onDone: (Boolean, String) -> Unit) {
            val appCtx = context.applicationContext
            Thread({
                val ts = nowTimeStr()
                val res = pushWithFallback(
                    context = appCtx,
                    packageName = appCtx.packageName,
                    appName = "SynoConnect 测试",
                    title = "手机测试通知",
                    text = "这是一条来自手机端的测试通知（$ts），用于验证电脑端 Windows 通知中心显示。",
                    timestampMs = System.currentTimeMillis(),
                    iconPng = loadAppIconPng(appCtx, appCtx.packageName),
                )
                onDone(res.first, res.second)
            }, "syno-notif-test").apply {
                isDaemon = true
                start()
            }
        }

        internal fun extractTitleAndText(n: Notification): Pair<String, String> {
            val extras = n.extras
            if (extras == null) {
                val ticker = n.tickerText?.toString()?.trim().orEmpty()
                return "" to ticker
            }
            val title = firstNonBlank(
                extras.getCharSequence(Notification.EXTRA_TITLE),
                extras.getCharSequence(Notification.EXTRA_TITLE_BIG),
                extras.getCharSequence(Notification.EXTRA_CONVERSATION_TITLE),
            )

            val plainText = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()?.trim().orEmpty()
            val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()?.trim().orEmpty()
            var body = when {
                bigText.isNotEmpty() && bigText.length >= plainText.length -> bigText
                plainText.isNotEmpty() -> plainText
                else -> ""
            }

            if (body.isEmpty()) {
                body = extractLastMessagingStyleText(extras)
            }
            if (body.isEmpty()) {
                val lines = extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)
                if (!lines.isNullOrEmpty()) {
                    body = lines.lastOrNull { !it.isNullOrBlank() }?.toString()?.trim().orEmpty()
                }
            }
            if (body.isEmpty()) {
                body = firstNonBlank(
                    extras.getCharSequence(Notification.EXTRA_SUB_TEXT),
                    extras.getCharSequence(Notification.EXTRA_SUMMARY_TEXT),
                    n.tickerText,
                )
            }
            return title to body
        }

        private fun extractLastMessagingStyleText(extras: Bundle): String {
            return try {
                @Suppress("DEPRECATION")
                val parcelables = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    extras.getParcelableArray(Notification.EXTRA_MESSAGES, Bundle::class.java)
                } else {
                    extras.getParcelableArray(Notification.EXTRA_MESSAGES)
                } ?: return ""
                for (i in parcelables.indices.reversed()) {
                    val b = parcelables[i] as? Bundle ?: continue
                    val msgText = b.getCharSequence("text")?.toString()?.trim().orEmpty()
                    if (msgText.isEmpty()) continue
                    val sender = b.getCharSequence("sender")?.toString()?.trim().orEmpty()
                    return if (sender.isNotEmpty()) "$sender: $msgText" else msgText
                }
                ""
            } catch (_: Exception) {
                ""
            }
        }

        private fun firstNonBlank(vararg values: CharSequence?): String {
            for (v in values) {
                val s = v?.toString()?.trim()
                if (!s.isNullOrEmpty()) return s
            }
            return ""
        }
    }
}

/** 带去重键的推送任务，便于在被线程池丢弃时释放 inFlight 键。 */
internal class KeyedTask(val key: String, private val body: () -> Unit) : Runnable {
    override fun run() = body()
}

/**
 * 有界队列满时丢弃最旧的排队任务（与 DiscardOldestPolicy 相同），但会把被丢弃的任务
 * 以及线程池关闭后被拒绝的任务交给 [onDropped]，让调用方清理其状态；不会抛出异常。
 */
internal class DropOldestReleasingPolicy(
    private val onDropped: (Runnable) -> Unit,
) : java.util.concurrent.RejectedExecutionHandler {
    override fun rejectedExecution(r: Runnable, executor: ThreadPoolExecutor) {
        if (executor.isShutdown) {
            onDropped(r)
            return
        }
        val oldest = executor.queue.poll()
        if (oldest != null) onDropped(oldest)
        if (!executor.queue.offer(r)) onDropped(r)
    }
}
