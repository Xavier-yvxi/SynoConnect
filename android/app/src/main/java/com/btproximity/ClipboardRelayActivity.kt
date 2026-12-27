package com.btproximity

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.WindowManager
import android.widget.Toast
import com.btproximity.KeyVault.lastSeenPcClipboardSeq

/**
 * 透明极简中继窗口：仅在需要获取瞬时窗口焦点以读取系统剪贴板时使用，
 * 读取后立即转发给 ProximityService 并无动画关闭（约 50ms）。
 */
class ClipboardRelayActivity : Activity() {
    private val handler = Handler(Looper.getMainLooper())
    private var handled = false
    private var showToast = false

    private val timeoutRunnable = Runnable {
        if (!handled) {
            handled = true
            finishSilently()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        showToast = intent?.getBooleanExtra(EXTRA_SHOW_TOAST, false) ?: false

        // 将窗口缩为左上角 1x1 透明点，避免遮挡或闪屏
        window.setLayout(1, 1)
        window.setGravity(Gravity.TOP or Gravity.START)
        window.addFlags(
            WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS
        )
        handler.postDelayed(timeoutRunnable, 700L)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus || handled) return
        handled = true
        handler.removeCallbacks(timeoutRunnable)

        val text = try {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            val clip = cm?.primaryClip
            if (clip != null && clip.itemCount > 0) {
                clip.getItemAt(0).coerceToText(this)?.toString()?.takeIf { it.isNotEmpty() }
            } else {
                null
            }
        } catch (_: Exception) {
            null
        }

        if (ProximityService.isRunning) {
            try {
                startService(
                    Intent(this, ProximityService::class.java)
                        .setAction(ProximityService.ACTION_SYNC_CLIPBOARD)
                        .putExtra(ProximityService.EXTRA_CLIPBOARD_TEXT, text)
                )
            } catch (_: Exception) {
            }
        } else if (KeyVault.isPaired(this)) {
            val host = KeyVault.resolvePcIp(this)
            if (!host.isNullOrBlank()) {
                val appCtx = applicationContext
                val op = if (!text.isNullOrEmpty()) ClipboardSyncClient.OP_PUSH_AND_PULL else ClipboardSyncClient.OP_PULL_ONLY
                Thread {
                    val res = ClipboardSyncClient.sync(appCtx, host, op, text, appCtx.lastSeenPcClipboardSeq)
                    if (res.ok && res.hasRemoteText && res.remoteText != null) {
                        appCtx.lastSeenPcClipboardSeq = res.pcSeq
                        android.os.Handler(android.os.Looper.getMainLooper()).post {
                            try {
                                val mgr = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return@post
                                mgr.setPrimaryClip(android.content.ClipData.newPlainText("SynoConnect", res.remoteText))
                            } catch (_: Exception) {
                            }
                        }
                    }
                }.start()
            }
        }

        if (showToast) {
            Toast.makeText(
                applicationContext,
                if (!text.isNullOrEmpty()) "正在同步手机剪贴板到电脑…" else "正在拉取电脑剪贴板…",
                Toast.LENGTH_SHORT
            ).show()
        }
        finishSilently()
    }

    private fun finishSilently() {
        finish()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            overrideActivityTransition(OVERRIDE_TRANSITION_CLOSE, 0, 0)
        } else {
            @Suppress("DEPRECATION")
            overridePendingTransition(0, 0)
        }
    }

    override fun onDestroy() {
        handler.removeCallbacks(timeoutRunnable)
        super.onDestroy()
    }

    companion object {
        const val EXTRA_SHOW_TOAST = "show_toast"
    }
}
