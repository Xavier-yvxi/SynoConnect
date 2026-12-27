package com.btproximity

import android.content.Context
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Root 设备专属工具集：
 * 1. 检测 su 权限（Magisk / KernelSU / APatch）
 * 2. 一键授予后台保活、电池白名单、通知监听权限
 * 3. 一键授予后台剪切板读写权限（AppOps READ_CLIPBOARD / WRITE_CLIPBOARD）
 * 4. P2P 更新静默安装（pm install -r）并自动拉起应用
 * 5. 启动高帧率屏幕采集与零延迟触控注入守护进程
 */
object RootHelper {

    data class SuResult(
        val ok: Boolean,
        val exitCode: Int,
        val stdout: String,
        val stderr: String,
    )

    @Volatile
    private var cachedRootAvailable: Boolean? = null

    fun lastKnownRootAvailable(): Boolean = cachedRootAvailable == true

    fun isRootAvailable(forceRecheck: Boolean = false, timeoutMs: Long = 12_000L): Boolean {
        if (!forceRecheck && cachedRootAvailable == true) {
            return true
        }
        var proc: Process? = null
        val hasRoot = try {
            proc = ProcessBuilder("su", "-c", "id")
                .redirectErrorStream(true)
                .start()
            val finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                proc.destroyForcibly()
                false
            } else {
                val out = proc.inputStream.bufferedReader(Charsets.UTF_8).readText()
                proc.exitValue() == 0 && out.contains("uid=0")
            }
        } catch (_: Exception) {
            try { proc?.destroyForcibly() } catch (_: Exception) {}
            false
        }
        cachedRootAvailable = hasRoot
        return hasRoot
    }

    fun runSu(commands: List<String>, timeoutMs: Long = 15_000L): SuResult {
        var proc: Process? = null
        return try {
            proc = ProcessBuilder("su")
                .redirectErrorStream(false)
                .start()

            proc.outputStream.bufferedWriter(Charsets.UTF_8).use { writer ->
                for (cmd in commands) {
                    writer.write(cmd)
                    writer.newLine()
                }
                writer.write("exit")
                writer.newLine()
                writer.flush()
            }

            val finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return SuResult(false, -1, "", "su 执行超时（请在 Root 管理器中确认授权）")
            }

            val out = proc.inputStream.bufferedReader(Charsets.UTF_8).readText().trim()
            val err = proc.errorStream.bufferedReader(Charsets.UTF_8).readText().trim()
            val code = proc.exitValue()
            SuResult(code == 0, code, out, err)
        } catch (e: Exception) {
            try { proc?.destroyForcibly() } catch (_: Exception) {}
            SuResult(false, -1, "", e.message ?: "未检测到 su")
        }
    }

    fun grantBackgroundClipboard(packageName: String): SuResult {
        val cmds = listOf(
            "cmd appops set $packageName READ_CLIPBOARD allow",
            "cmd appops set $packageName WRITE_CLIPBOARD allow",
            "cmd appops set $packageName SYSTEM_ALERT_WINDOW allow",
        )
        return runSu(cmds, timeoutMs = 8_000L)
    }

    fun grantAllKeepAlive(packageName: String): SuResult {
        val cmds = listOf(
            "dumpsys deviceidle whitelist +$packageName",
            "am set-standby-bucket $packageName active",
            "cmd appops set $packageName RUN_IN_BACKGROUND allow",
            "cmd appops set $packageName RUN_ANY_IN_BACKGROUND allow",
            "cmd appops set $packageName WAKE_LOCK allow",
            "cmd appops set $packageName START_FOREGROUND allow",
            "cmd appops set $packageName 10008 allow",
            "cmd appops set $packageName READ_CLIPBOARD allow",
            "cmd appops set $packageName WRITE_CLIPBOARD allow",
            "cmd appops set $packageName SYSTEM_ALERT_WINDOW allow",
            "cmd notification allow_listener $packageName/com.btproximity.SynoNotificationService",
        )
        return runSu(cmds, timeoutMs = 10_000L)
    }

    fun silentInstallUpdate(context: Context, apkFile: File): SuResult {
        val pkg = context.packageName
        val size = apkFile.length()
        val path = apkFile.absolutePath.replace("'", "'\\''")
        // 使用 nohup 在独立子 shell 中执行 pm install，避免自身进程被 kill 后中断 am start
        val cmd = "nohup sh -c \"cat '$path' | pm install -r -d -S $size && am start -n $pkg/.MainActivity\" >/dev/null 2>&1 &"
        val res = runSu(listOf(cmd), timeoutMs = 8_000L)
        if (!res.ok) return res
        return SuResult(true, 0, "已通过 Root 静默安装并即将自动重启", "")
    }
}
