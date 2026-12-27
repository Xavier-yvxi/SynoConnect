package com.btproximity

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import androidx.core.content.ContextCompat
import com.btproximity.KeyVault.autoStartOnBoot
import com.btproximity.KeyVault.notificationMirrorEnabled

/**
 * 开机完成或本应用被覆盖升级（含 P2P / Root 静默更新）后，如果已配对、已授权蓝牙权限且用户开启了
 * "开机自动启动服务"，则拉起前台服务。覆盖安装会强制停止进程，START_STICKY 服务不会被系统重启，
 * 因此必须监听 MY_PACKAGE_REPLACED，否则更新后电脑会一直检测不到手机直到用户手动打开 App。
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action
        if (!isHandledAction(action)) return
        val label = if (action == Intent.ACTION_MY_PACKAGE_REPLACED) "更新后" else "开机"
        val paired = try {
            KeyVault.isPaired(context)
        } catch (e: Exception) {
            Log.e(ProximityService.TAG, "${label}检查配对状态失败: ${e.javaClass.simpleName}: ${e.message}")
            ProximityService.recordError("${label}检查配对状态失败: ${e.javaClass.simpleName}")
            return
        }
        if (!paired) {
            Log.i(ProximityService.TAG, "${label}自启跳过：尚未配对")
            return
        }
        val autoStart = try {
            context.autoStartOnBoot
        } catch (e: Exception) {
            Log.e(ProximityService.TAG, "读取开机自启开关失败: ${e.javaClass.simpleName}: ${e.message}")
            return
        }
        if (!autoStart) {
            Log.i(ProximityService.TAG, "${label}自启跳过：用户已关闭开关")
            return
        }
        if (!ProximityService.hasRequiredBtPermissions(context)) {
            Log.w(ProximityService.TAG, "${label}自启跳过：缺少蓝牙权限")
            ProximityService.recordError("${label}自启跳过：缺少蓝牙权限")
            return
        }
        try {
            if (context.notificationMirrorEnabled) {
                SynoNotificationService.requestRebindIfEnabled(context.applicationContext)
            }
        } catch (_: Exception) {
        }
        try {
            val svc = Intent(context, ProximityService::class.java)
            ContextCompat.startForegroundService(context, svc)
            Log.i(ProximityService.TAG, "${label}已请求启动 ProximityService")
        } catch (e: Exception) {
            Log.e(ProximityService.TAG, "${label}启动服务失败: ${e.javaClass.simpleName}: ${e.message}")
            ProximityService.recordError("${label}启动失败: ${e.javaClass.simpleName}")
        }
    }

    companion object {
        /** 触发自启的广播：开机完成、部分 ROM 的快速开机、本应用覆盖安装完成。 */
        internal fun isHandledAction(action: String?): Boolean = when (action) {
            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED,
            "android.intent.action.QUICKBOOT_POWERON",
            "com.htc.intent.action.QUICKBOOT_POWERON" -> true
            else -> false
        }
    }
}
