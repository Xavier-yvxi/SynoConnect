package com.btproximity

import android.content.Context
import android.content.ContextWrapper
import android.graphics.Bitmap
import android.graphics.PixelFormat
import android.graphics.Rect
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.hardware.display.VirtualDisplayConfig
import android.media.ImageReader
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import android.system.Os
import android.view.InputDevice
import android.view.InputEvent
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.Surface
import dalvik.system.PathClassLoader
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.InputStreamReader
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.Executor
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * 以 Root 身份通过 app_process 运行的超高帧率屏幕采集与零延迟触控注入守护进程：
 * 1. 首选 VirtualDisplay -> MediaCodec H.264 硬件编码直出（零拷贝，支持 60-120 FPS）
 * 2. 次选 VirtualDisplay -> ImageReader GPU 缩放 JPEG（~35 FPS）
 * 3. 兜底 screencap 管道采集
 *
 * stdout 二进制帧：[1B kind: 1=JPEG, 2=STATUS, 3=H264(不可按需出关键帧), 4=H264 关键帧(含 SPS/PPS), 5=H264 非关键帧]
 *                  [4B origW][4B origH][4B len][bytes]（kind 定义见 [MirrorKinds]）
 * stdin 控制命令：T / S / K / Q，以及 I（立即请求关键帧）、B <bps>（调整编码码率）
 */
object RootMirrorDaemon {

    private const val H264_WIDTH = 960
    private const val H264_BITRATE = 10_000_000
    private const val H264_I_FRAME_INTERVAL_S = 3
    private const val JPEG_MAX_WIDTH = 540
    @Volatile private var jpegQuality = 65
    @Volatile private var targetBps = H264_BITRATE

    @Volatile
    private var running = true

    @Volatile
    private var screenW = 1080

    @Volatile
    private var screenH = 2340

    /** 当前 MediaCodec 编码器，供 stdin 命令 I（请求关键帧）/ B（调整码率）使用。 */
    @Volatile
    private var activeCodec: MediaCodec? = null

    private var inputMgrObj: Any? = null
    private var injectMethod: Method? = null
    private var lastDownTime = 0L

    @JvmStatic
    fun main(args: Array<String>) {
        bypassHiddenApiRestrictions()
        try {
            @Suppress("DEPRECATION")
            Looper.prepareMainLooper()
        } catch (_: Throwable) {
            try { Looper.prepare() } catch (_: Throwable) {}
        }

        initInputInjector()
        kotlin.concurrent.thread(isDaemon = true, name = "mirror-panel-restore") {
            while (running) {
                Thread.sleep(1000)
                if (panelDeadline != 0L && SystemClock.elapsedRealtime() >= panelDeadline) setPanel(false)
            }
        }

        val out = DataOutputStream(BufferedOutputStream(System.out, 262144))
        val cmdThread = Thread({
            try {
                val reader = BufferedReader(InputStreamReader(System.`in`, Charsets.UTF_8))
                while (running) {
                    val line = reader.readLine() ?: break
                    handleCommand(line.trim(), out)
                }
            } catch (_: Exception) {
            } finally {
                running = false
                setPanel(false)
            }
        }, "root-mirror-cmd")
        cmdThread.isDaemon = true
        cmdThread.start()

        try {
            runCaptureChain(out)
        } finally {
            // MediaCodec / Looper 等非守护线程可能让 root 进程在会话结束后继续存活，显式退出
            running = false
            setPanel(false)
            try { out.flush() } catch (_: Throwable) {}
            Runtime.getRuntime().halt(0)
        }
    }

    private fun runCaptureChain(out: DataOutputStream) {
        // 1. 优先 MediaCodec H.264 硬件编码直出（60-120 FPS）
        if (tryMediaCodecH264Loop(out)) return
        // 2. 次选系统原生 screenrecord H.264 硬件流（60 FPS，无视 Java 隐藏 API 限制）
        if (running && tryScreenrecordH264Loop(out)) return
        // 3. 备选 VirtualDisplay + ImageReader JPEG
        if (running && tryVirtualDisplayJpegLoop(out)) return
        // 3. 兜底 screencap
        if (running) {
            sendStatus(out, "已回退 screencap 管道采集")
            runScreencapFallbackLoop(out)
        }
    }

    private fun bypassHiddenApiRestrictions() {
        try {
            val vmRuntimeClass = Class.forName("dalvik.system.VMRuntime")
            val getRuntime = vmRuntimeClass.getDeclaredMethod("getRuntime")
            val runtime = getRuntime.invoke(null)
            val setHiddenApiExemptions =
                vmRuntimeClass.getDeclaredMethod("setHiddenApiExemptions", Array<String>::class.java)
            setHiddenApiExemptions.invoke(runtime, arrayOf("L"))
        } catch (_: Throwable) {
        }
    }

    private fun sendStatus(out: DataOutputStream, msg: String) {
        try {
            val bytes = msg.toByteArray(Charsets.UTF_8)
            synchronized(out) {
                out.writeByte(MirrorKinds.STATUS.toInt())
                out.writeInt(screenW.coerceAtLeast(1))
                out.writeInt(screenH.coerceAtLeast(1))
                out.writeInt(bytes.size)
                out.write(bytes)
                out.flush()
            }
        } catch (_: Throwable) {
        }
    }

    private fun queryPhysicalDisplaySize(): Pair<Int, Int> {
        var proc: Process? = null
        try {
            proc = ProcessBuilder("wm", "size").start()
            val text = proc.inputStream.bufferedReader().readText()
            val match = Regex("(\\d+)x(\\d+)").findAll(text).lastOrNull()
            if (match != null) {
                val w = match.groupValues[1].toInt()
                val h = match.groupValues[2].toInt()
                if (w in 240..4096 && h in 240..4096) return w to h
            }
        } catch (_: Throwable) {
        } finally {
            try { proc?.destroy() } catch (_: Exception) {}
        }
        return 1080 to 2340
    }

    /** 读取当前逻辑分辨率（会随横竖屏旋转自动交换宽高）。 */
    private fun queryLogicalDisplaySize(): Pair<Int, Int> {
        try {
            val dmgCls = Class.forName("android.hardware.display.DisplayManagerGlobal")
            val dmg = dmgCls.getMethod("getInstance").invoke(null)
            val info = dmgCls.getMethod("getDisplayInfo", Int::class.javaPrimitiveType).invoke(dmg, 0)
            if (info != null) {
                val lw = info.javaClass.getField("logicalWidth").getInt(info)
                val lh = info.javaClass.getField("logicalHeight").getInt(info)
                if (lw in 240..4096 && lh in 240..4096) return lw to lh
            }
        } catch (_: Throwable) {
        }
        return queryPhysicalDisplaySize()
    }

    private class MirroredDisplay(
        val backend: String,
        private val onRelease: () -> Unit,
    ) {
        fun release() {
            try { onRelease() } catch (_: Throwable) {}
        }
    }

    private class PackageContextWrapper(base: Context, private val pkgName: String) : ContextWrapper(base) {
        override fun getPackageName(): String = pkgName
        override fun getOpPackageName(): String = pkgName
        override fun getApplicationContext(): Context = this
    }

    @Volatile
    private var cachedSystemContext: Context? = null

    private fun obtainSystemContext(): Context? {
        cachedSystemContext?.let { return it }
        return try {
            val atCls = Class.forName("android.app.ActivityThread")
            val systemMain = atCls.getMethod("systemMain")
            val at = systemMain.invoke(null)
            val getSystemContext = atCls.getMethod("getSystemContext")
            (getSystemContext.invoke(at) as? Context)?.also { cachedSystemContext = it }
        } catch (_: Throwable) {
            null
        }
    }

    private fun unwrapCause(t: Throwable): Throwable {
        var cur = t
        while (cur is InvocationTargetException && cur.targetException != null) {
            cur = cur.targetException
        }
        return cur
    }

    private fun createViaDisplayManagerGlobal(
        outW: Int,
        outH: Int,
        surface: Surface,
        errors: MutableList<String>,
    ): MirroredDisplay? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            errors.add("DMG: skipped(api<30)")
            return null
        }
        val sysCtx = obtainSystemContext()
        if (sysCtx == null) {
            errors.add("DMG: no systemContext")
            return null
        }
        val dmgCls = try {
            Class.forName("android.hardware.display.DisplayManagerGlobal")
        } catch (t: Throwable) {
            errors.add("DMG.cls: ${unwrapCause(t).javaClass.simpleName}")
            return null
        }
        val dmg = try {
            dmgCls.getMethod("getInstance").invoke(null)
        } catch (t: Throwable) {
            errors.add("DMG.inst: ${unwrapCause(t).javaClass.simpleName}")
            return null
        }
        val createMethod = dmgCls.methods.firstOrNull { m ->
            m.name == "createVirtualDisplay" &&
                m.parameterTypes.size == 5 &&
                m.parameterTypes[2] == VirtualDisplayConfig::class.java
        }
        if (createMethod == null) {
            errors.add("DMG: no createVirtualDisplay(5)")
            return null
        }

        val flagCandidates = intArrayOf(
            DisplayManager.VIRTUAL_DISPLAY_FLAG_PUBLIC or
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR or
                DisplayManager.VIRTUAL_DISPLAY_FLAG_SECURE,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_PUBLIC or
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR
        )

        fun buildConfig(flags: Int): VirtualDisplayConfig {
            val builder = VirtualDisplayConfig.Builder("syno_mirror", outW, outH, 160)
                .setSurface(surface)
                .setFlags(flags)
            try {
                builder.javaClass
                    .getMethod("setRequestedRefreshRate", Float::class.javaPrimitiveType)
                    .invoke(builder, 120f)
            } catch (_: Throwable) {
            }
            return builder.build()
        }

        fun invokeCreate(pkgName: String, flags: Int): VirtualDisplay? {
            val ctx = PackageContextWrapper(sysCtx, pkgName)
            val cfg = buildConfig(flags)
            val arg4: Any? = when (createMethod.parameterTypes[4]) {
                Executor::class.java -> Executor { it.run() }
                Handler::class.java -> Handler(Looper.getMainLooper())
                else -> null
            }
            return createMethod.invoke(dmg, ctx, null, cfg, null, arg4) as? VirtualDisplay
        }

        val pkgCandidates = if (Os.getuid() == 0) {
            listOf("android", "com.android.shell")
        } else {
            listOf("com.android.shell", "android")
        }

        var sawSecurityOrPkgError = false
        for (pkg in pkgCandidates) {
            for (flags in flagCandidates) {
                try {
                    val vd = invokeCreate(pkg, flags)
                    if (vd != null) {
                        return MirroredDisplay("DisplayManagerGlobal($pkg)") { vd.release() }
                    }
                } catch (t: Throwable) {
                    val cause = unwrapCause(t)
                    if (cause is SecurityException || cause.message?.contains("packageName", true) == true) {
                        sawSecurityOrPkgError = true
                    }
                    errors.add("DMG($pkg,0x${flags.toString(16)}): ${cause.javaClass.simpleName}:${cause.message}")
                }
            }
        }

        // 若以 uid=0 (root) 调用被 validatePackageName 拒绝，降权到 shell (uid=2000) 后重试
        if (sawSecurityOrPkgError && Os.getuid() == 0) {
            try {
                Os.setgid(2000)
                Os.setuid(2000)
                for (flags in flagCandidates) {
                    try {
                        val vd = invokeCreate("com.android.shell", flags)
                        if (vd != null) {
                            return MirroredDisplay("DisplayManagerGlobal(shell)") { vd.release() }
                        }
                    } catch (t: Throwable) {
                        val cause = unwrapCause(t)
                        errors.add("DMG(uid2000,0x${flags.toString(16)}): ${cause.javaClass.simpleName}:${cause.message}")
                    }
                }
            } catch (t: Throwable) {
                val cause = unwrapCause(t)
                errors.add("DMG.setuid2000: ${cause.javaClass.simpleName}:${cause.message}")
            }
        }
        return null
    }

    private fun createViaSurfaceOrDisplayControl(
        origW: Int,
        origH: Int,
        outW: Int,
        outH: Int,
        surface: Surface,
        errors: MutableList<String>,
    ): MirroredDisplay? {
        return try {
            val scCls = Class.forName("android.view.SurfaceControl")
            val openTx = scCls.getMethod("openTransaction")
            val closeTx = scCls.getMethod("closeTransaction")
            val setDisplaySurface = scCls.getMethod("setDisplaySurface", IBinder::class.java, Surface::class.java)
            val setDisplayProjection = scCls.getMethod(
                "setDisplayProjection",
                IBinder::class.java,
                Int::class.javaPrimitiveType,
                Rect::class.java,
                Rect::class.java
            )
            val setDisplayLayerStack = scCls.getMethod(
                "setDisplayLayerStack",
                IBinder::class.java,
                Int::class.javaPrimitiveType
            )

            val candidates = mutableListOf<Pair<String, Class<*>>>()
            if (Build.VERSION.SDK_INT < 34) {
                candidates.add("SurfaceControl" to scCls)
            } else {
                try {
                    val loader = PathClassLoader("/system/framework/services.jar", ClassLoader.getSystemClassLoader())
                    candidates.add("DisplayControl" to loader.loadClass("com.android.server.display.DisplayControl"))
                } catch (t: Throwable) {
                    errors.add("DisplayControl.load: ${unwrapCause(t).javaClass.simpleName}")
                }
                candidates.add("SurfaceControl" to scCls)
            }

            for ((label, cls) in candidates) {
                val destroyDisplay = try {
                    cls.getMethod("destroyDisplay", IBinder::class.java)
                } catch (_: Throwable) {
                    null
                }
                if (destroyDisplay == null) {
                    errors.add("$label: no destroyDisplay")
                    continue
                }
                val token: IBinder? = try {
                    val m2 = cls.getMethod("createDisplay", String::class.java, Boolean::class.javaPrimitiveType)
                    m2.invoke(null, "syno_mirror", false) as? IBinder
                } catch (t2: Throwable) {
                    try {
                        val m3 = cls.getMethod(
                            "createDisplay",
                            String::class.java,
                            Boolean::class.javaPrimitiveType,
                            Float::class.javaPrimitiveType
                        )
                        m3.invoke(null, "syno_mirror", false, 120f) as? IBinder
                    } catch (t3: Throwable) {
                        val c2 = unwrapCause(t2)
                        val c3 = unwrapCause(t3)
                        errors.add("$label.create: ${c2.javaClass.simpleName} / ${c3.javaClass.simpleName}")
                        null
                    }
                }
                if (token == null) continue

                openTx.invoke(null)
                try {
                    setDisplaySurface.invoke(null, token, surface)
                    setDisplayProjection.invoke(null, token, 0, Rect(0, 0, origW, origH), Rect(0, 0, outW, outH))
                    setDisplayLayerStack.invoke(null, token, 0)
                } finally {
                    closeTx.invoke(null)
                }
                return MirroredDisplay(label) { destroyDisplay.invoke(null, token) }
            }
            null
        } catch (t: Throwable) {
            val cause = unwrapCause(t)
            errors.add("SC/DC: ${cause.javaClass.simpleName}:${cause.message}")
            null
        }
    }

    private fun createMirroredVirtualDisplay(
        origW: Int,
        origH: Int,
        outW: Int,
        outH: Int,
        surface: Surface,
        errors: MutableList<String>,
    ): MirroredDisplay? {
        if (Build.VERSION.SDK_INT >= 34) {
            createViaDisplayManagerGlobal(outW, outH, surface, errors)?.let { return it }
            createViaSurfaceOrDisplayControl(origW, origH, outW, outH, surface, errors)?.let { return it }
        } else {
            createViaSurfaceOrDisplayControl(origW, origH, outW, outH, surface, errors)?.let { return it }
            createViaDisplayManagerGlobal(outW, outH, surface, errors)?.let { return it }
        }
        return null
    }

    private fun configureH264Codec(encW: Int, encH: Int): MediaCodec {
        val fpsCandidates = intArrayOf(120, 60)
        var lastErr: Throwable? = null
        for (fps in fpsCandidates) {
            val codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
            try {
                val format = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, encW, encH).apply {
                    setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface)
                    setInteger(MediaFormat.KEY_BIT_RATE, targetBps)
                    setInteger(MediaFormat.KEY_FRAME_RATE, fps)
                    // 1s 一个 IDR 会造成每秒一次的码率尖峰（Wi-Fi 下表现为周期性微卡顿）；拥塞丢帧时客户端会按需请求关键帧
                    setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, H264_I_FRAME_INTERVAL_S)
                    try { setInteger("max-bframes", 0) } catch (_: Throwable) {}
                    try { setInteger(MediaFormat.KEY_PRIORITY, 0) } catch (_: Throwable) {}
                    if (fps >= 120) {
                        try { setInteger(MediaFormat.KEY_OPERATING_RATE, fps) } catch (_: Throwable) {}
                    }
                    try { setInteger("low-latency", 1) } catch (_: Throwable) {}
                    try { setInteger("latency", 1) } catch (_: Throwable) {}
                    try { setLong(MediaFormat.KEY_REPEAT_PREVIOUS_FRAME_AFTER, 100_000L) } catch (_: Throwable) {}
                }
                codec.configure(format, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
                return codec
            } catch (t: Throwable) {
                lastErr = t
                try { codec.release() } catch (_: Throwable) {}
            }
        }
        throw (lastErr ?: IllegalStateException("MediaCodec configure failed"))
    }

    private fun tryMediaCodecH264Loop(out: DataOutputStream): Boolean {
        while (running) {
            var codec: MediaCodec? = null
            var inputSurface: Surface? = null
            var mirroredDisplay: MirroredDisplay? = null
            var rotateRequested = false

            try {
                val (origW, origH) = queryLogicalDisplaySize()
                screenW = origW
                screenH = origH

                val maxW = if (origW > origH) 1440 else H264_WIDTH
                val rawW = if (origW > maxW) maxW else origW
                val encW = ((rawW + 8) / 16) * 16
                val rawH = (origH.toFloat() * encW / origW.toFloat()).roundToInt()
                val encH = (((rawH + 8) / 16) * 16).coerceAtLeast(16)

                codec = configureH264Codec(encW, encH)
                inputSurface = codec.createInputSurface()
                codec.start()

                val errors = mutableListOf<String>()
                mirroredDisplay = createMirroredVirtualDisplay(origW, origH, encW, encH, inputSurface, errors)
                if (mirroredDisplay == null) {
                    sendStatus(out, "H.264 虚拟屏失败: ${errors.joinToString("; ")}")
                    return false
                }

                sendStatus(out, "H.264 已就绪 (${mirroredDisplay.backend} · ${encW}x${encH})，等待首帧…")

                val info = MediaCodec.BufferInfo()
                var gotFirst = false
                val waitStart = SystemClock.uptimeMillis()
                var lastOrientCheckMs = waitStart
                var configBytes: ByteArray? = null
                var frameBuf = ByteArray(256 * 1024)
                activeCodec = codec

                while (running) {
                    val nowMs = SystemClock.uptimeMillis()
                    if (nowMs - lastOrientCheckMs >= 450L) {
                        lastOrientCheckMs = nowMs
                        val (curW, curH) = queryLogicalDisplaySize()
                        if ((curW > curH) != (origW > origH)) {
                            rotateRequested = true
                            break
                        }
                    }

                    var timeoutUs = 15_000L
                    while (running) {
                        val idx = codec.dequeueOutputBuffer(info, timeoutUs)
                        if (idx >= 0) {
                            gotFirst = true
                            timeoutUs = 0L
                            try {
                                val buf = codec.getOutputBuffer(idx)
                                if (buf != null && info.size > 0) {
                                    buf.position(info.offset)
                                    buf.limit(info.offset + info.size)
                                    if ((info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                                        configBytes = ByteArray(info.size).also { buf.get(it) }
                                    } else {
                                        val isKey = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
                                        val csd = if (isKey) configBytes else null
                                        val total = info.size + (csd?.size ?: 0)
                                        if (frameBuf.size < total) frameBuf = ByteArray(total + total / 2)
                                        var off = 0
                                        if (csd != null) {
                                            System.arraycopy(csd, 0, frameBuf, 0, csd.size)
                                            off = csd.size
                                        }
                                        buf.get(frameBuf, off, info.size)
                                        val kind = if (isKey) MirrorKinds.H264_KEY else MirrorKinds.H264_DELTA
                                        synchronized(out) {
                                            out.writeByte(kind.toInt())
                                            out.writeInt(origW)
                                            out.writeInt(origH)
                                            out.writeInt(total)
                                            out.write(frameBuf, 0, total)
                                            out.flush()
                                        }
                                    }
                                }
                            } finally {
                                codec.releaseOutputBuffer(idx, false)
                            }
                        } else if (idx == MediaCodec.INFO_TRY_AGAIN_LATER) {
                            if (!gotFirst && SystemClock.uptimeMillis() - waitStart > 2000L) {
                                sendStatus(out, "H.264 首帧超时 (${mirroredDisplay.backend})，尝试回退…")
                                return false
                            }
                            break
                        } else if (idx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                            timeoutUs = 0L
                        } else {
                            break
                        }
                    }
                }
                if (!rotateRequested) return true
            } catch (t: Throwable) {
                val cause = unwrapCause(t)
                sendStatus(out, "H.264 异常回退: ${cause.javaClass.simpleName}: ${cause.message}")
                return false
            } finally {
                activeCodec = null
                mirroredDisplay?.release()
                try { codec?.stop() } catch (_: Throwable) {}
                try { codec?.release() } catch (_: Throwable) {}
                try { inputSurface?.release() } catch (_: Throwable) {}
            }
        }
        return true
    }

    private fun tryScreenrecordH264Loop(out: DataOutputStream): Boolean {
        val (origW, origH) = queryPhysicalDisplaySize()
        screenW = origW
        screenH = origH

        val rawW = if (origW > 720) 720 else origW
        val encW = ((rawW + 8) / 16) * 16
        val rawH = (origH.toFloat() * encW / origW.toFloat()).roundToInt()
        val encH = (((rawH + 8) / 16) * 16).coerceAtLeast(16)

        var gotAnyFrame = false
        while (running) {
            var proc: Process? = null
            try {
                proc = ProcessBuilder(
                    "screenrecord",
                    "--output-format=h264",
                    "--bit-rate=8000000",
                    "--size=${encW}x${encH}",
                    "--time-limit=180",
                    "-"
                ).start()

                val pRef = proc
                val watchdog = if (!gotAnyFrame) {
                    Thread({
                        try {
                            Thread.sleep(1600L)
                            if (!gotAnyFrame) {
                                try { pRef.destroyForcibly() } catch (_: Throwable) {}
                            }
                        } catch (_: InterruptedException) {}
                    }, "sr-watchdog").apply { isDaemon = true; start() }
                } else null

                val input = BufferedInputStream(proc.inputStream, 131072)
                val readBuf = ByteArray(32768)
                val splitter = AnnexBAccessUnitSplitter { data, off, length, _ ->
                    if (!gotAnyFrame) {
                        gotAnyFrame = true
                        watchdog?.interrupt()
                        sendStatus(out, "screenrecord H.264 硬编 (${encW}x${encH})")
                    }
                    // screenrecord 无法按需出关键帧，因此用 KIND H264（客户端不对其丢帧）
                    synchronized(out) {
                        out.writeByte(MirrorKinds.H264.toInt())
                        out.writeInt(origW)
                        out.writeInt(origH)
                        out.writeInt(length)
                        out.write(data, off, length)
                        out.flush()
                    }
                }

                while (running) {
                    val n = input.read(readBuf)
                    if (n < 0) break
                    splitter.feed(readBuf, 0, n)
                }
                watchdog?.interrupt()
                if (!gotAnyFrame) return false
            } catch (_: Throwable) {
                if (!gotAnyFrame) return false
                break
            } finally {
                try { proc?.destroyForcibly() } catch (_: Throwable) {}
            }
        }
        return gotAnyFrame
    }

    private fun tryVirtualDisplayJpegLoop(out: DataOutputStream): Boolean {
        while (running) {
            var mirroredDisplay: MirroredDisplay? = null
            var imageReader: ImageReader? = null
            var rotateRequested = false

            try {
                val (origW, origH) = queryLogicalDisplaySize()
                screenW = origW
                screenH = origH

                val maxEdge = if (origW > origH) 960 else JPEG_MAX_WIDTH
                val scale = origW.toFloat() / maxEdge.toFloat()
                val sw = if (scale > 1f) maxEdge else origW
                val sh = if (scale > 1f) (origH / scale).roundToInt().coerceAtLeast(1) else origH

                imageReader = ImageReader.newInstance(sw, sh, PixelFormat.RGBA_8888, 3)
                val errors = mutableListOf<String>()
                mirroredDisplay = createMirroredVirtualDisplay(origW, origH, sw, sh, imageReader.surface, errors)
                if (mirroredDisplay == null) {
                    sendStatus(out, "VD-JPEG 虚拟屏失败: ${errors.joinToString("; ")}")
                    return false
                }

                sendStatus(out, "VD-JPEG 已就绪 (${mirroredDisplay.backend} · ${sw}x${sh})")

                var gotFirst = false
                val waitStart = SystemClock.uptimeMillis()
                var lastOrientCheckMs = waitStart
                val jpegBuf = ByteArrayOutputStream(65536)
                var reuseBmp: Bitmap? = null

                while (running) {
                    val nowMs = SystemClock.uptimeMillis()
                    if (nowMs - lastOrientCheckMs >= 500L) {
                        lastOrientCheckMs = nowMs
                        val (curW, curH) = queryLogicalDisplaySize()
                        if ((curW > curH) != (origW > origH)) {
                            rotateRequested = true
                            break
                        }
                    }

                    val img = imageReader.acquireLatestImage()
                if (img == null) {
                    if (!gotFirst && SystemClock.uptimeMillis() - waitStart > 900L) {
                        return false
                    }
                    Thread.sleep(6)
                    continue
                }
                gotFirst = true
                try {
                    val plane = img.planes[0]
                    val buffer = plane.buffer
                    val pixelStride = plane.pixelStride
                    val rowStride = plane.rowStride
                    val rowPadding = rowStride - pixelStride * sw
                    val bmpW = sw + rowPadding / pixelStride

                    if (reuseBmp == null || reuseBmp.width != bmpW || reuseBmp.height != sh) {
                        reuseBmp?.recycle()
                        reuseBmp = Bitmap.createBitmap(bmpW, sh, Bitmap.Config.ARGB_8888)
                    }
                    reuseBmp.copyPixelsFromBuffer(buffer)
                    val cropped = if (bmpW == sw) reuseBmp else Bitmap.createBitmap(reuseBmp, 0, 0, sw, sh)

                    jpegBuf.reset()
                    cropped.compress(Bitmap.CompressFormat.JPEG, jpegQuality, jpegBuf)
                    if (cropped !== reuseBmp) cropped.recycle()

                    val bytes = jpegBuf.toByteArray()
                    synchronized(out) {
                        out.writeByte(MirrorKinds.JPEG.toInt())
                        out.writeInt(origW)
                        out.writeInt(origH)
                        out.writeInt(bytes.size)
                        out.write(bytes)
                        out.flush()
                    }
                } finally {
                    img.close()
                }
            }
                reuseBmp?.recycle()
                if (!rotateRequested) return true
            } catch (t: Throwable) {
                val cause = unwrapCause(t)
                sendStatus(out, "VD-JPEG 异常回退: ${cause.javaClass.simpleName}: ${cause.message}")
                return false
            } finally {
                mirroredDisplay?.release()
                try { imageReader?.close() } catch (_: Throwable) {}
            }
        }
        return true
    }

    private fun runScreencapFallbackLoop(out: DataOutputStream) {
        val jpegBuf = ByteArrayOutputStream(65536)
        var lastFrameSig = 0L

        while (running) {
            try {
                val cap = captureRawFrame()
                if (cap != null) {
                    screenW = cap.origW
                    screenH = cap.origH

                    var sig = (cap.scaledW.toLong() shl 32) xor cap.scaledH.toLong()
                    val step = max(1, cap.pixels.size / 64)
                    var i = 0
                    while (i < cap.pixels.size) {
                        sig = sig * 31L + cap.pixels[i].toLong()
                        i += step
                    }

                    if (sig != lastFrameSig) {
                        lastFrameSig = sig
                        val bmp = Bitmap.createBitmap(cap.pixels, cap.scaledW, cap.scaledH, Bitmap.Config.ARGB_8888)
                        jpegBuf.reset()
                        bmp.compress(Bitmap.CompressFormat.JPEG, jpegQuality, jpegBuf)
                        bmp.recycle()
                        val bytes = jpegBuf.toByteArray()

                        synchronized(out) {
                            out.writeByte(MirrorKinds.JPEG.toInt())
                            out.writeInt(cap.origW)
                            out.writeInt(cap.origH)
                            out.writeInt(bytes.size)
                            out.write(bytes)
                            out.flush()
                        }
                    } else {
                        Thread.sleep(45)
                    }
                } else {
                    Thread.sleep(100)
                }
            } catch (_: Throwable) {
                break
            }
        }
    }

    private class RawFrame(
        val origW: Int,
        val origH: Int,
        val scaledW: Int,
        val scaledH: Int,
        val pixels: IntArray,
    )

    private fun captureRawFrame(): RawFrame? {
        var proc: Process? = null
        return try {
            proc = ProcessBuilder("screencap").start()
            val bis = BufferedInputStream(proc.inputStream, 131072)
            val hdr = ByteArray(12)
            if (!readFully(bis, hdr, 12)) return null
            val bb = ByteBuffer.wrap(hdr).order(ByteOrder.LITTLE_ENDIAN)
            val w = bb.int
            val h = bb.int
            val fmt = bb.int
            if (w <= 0 || h <= 0 || w > 4096 || h > 4096 || fmt <= 0) return null

            val totalBytes = w * h * 4
            val raw = ByteArray(totalBytes)
            if (!readFully(bis, raw, totalBytes)) return null

            val scale = max(1, (w + JPEG_MAX_WIDTH - 1) / JPEG_MAX_WIDTH)
            val sw = w / scale
            val sh = h / scale
            val pixels = IntArray(sw * sh)

            var dstIdx = 0
            var sy = 0
            while (sy < sh) {
                val rowOff = (sy * scale) * w * 4
                var sx = 0
                while (sx < sw) {
                    val off = rowOff + (sx * scale) * 4
                    val r = raw[off].toInt() and 0xFF
                    val g = raw[off + 1].toInt() and 0xFF
                    val b = raw[off + 2].toInt() and 0xFF
                    val a = raw[off + 3].toInt() and 0xFF
                    pixels[dstIdx++] = (a shl 24) or (r shl 16) or (g shl 8) or b
                    sx++
                }
                sy++
            }
            RawFrame(w, h, sw, sh, pixels)
        } catch (_: Throwable) {
            null
        } finally {
            try { proc?.destroy() } catch (_: Exception) {}
        }
    }

    private fun readFully(input: BufferedInputStream, buf: ByteArray, len: Int): Boolean {
        var off = 0
        while (off < len) {
            val n = input.read(buf, off, len - off)
            if (n < 0) return false
            off += n
        }
        return true
    }

    private fun initInputInjector() {
        val candidates = listOf(
            "android.hardware.input.InputManagerGlobal",
            "android.hardware.input.InputManager",
        )
        for (clsName in candidates) {
            try {
                val cls = Class.forName(clsName)
                val getInst = cls.getMethod("getInstance")
                val inst = getInst.invoke(null)
                val inject = cls.getMethod("injectInputEvent", InputEvent::class.java, Int::class.javaPrimitiveType)
                inputMgrObj = inst
                injectMethod = inject
                return
            } catch (_: Throwable) {
            }
        }
    }

    @Volatile private var panelDeadline = 0L
    private var displayToken: IBinder? = null
    private var powerMethod: java.lang.reflect.Method? = null

    // Only change physical display power. Never change lock settings or dismiss the keyguard.
    @Synchronized private fun setPanel(dark: Boolean) {
        if (dark && !running) return
        if (dark && panelDeadline != 0L) {
            panelDeadline = SystemClock.elapsedRealtime() + 15000
            return
        }
        if (!dark && panelDeadline == 0L) return
        try {
            if (displayToken == null) {
                val sc = Class.forName("android.view.SurfaceControl")
                val dc = runCatching { Class.forName("com.android.server.display.DisplayControl") }.getOrNull()
                val provider = listOfNotNull(sc, dc).firstOrNull { cls ->
                    cls.methods.any { it.name == "getPhysicalDisplayIds" }
                }
                val token = if (provider != null) {
                    val ids = provider.getMethod("getPhysicalDisplayIds").invoke(null) as LongArray
                    provider.getMethod("getPhysicalDisplayToken", Long::class.javaPrimitiveType).invoke(null, ids.first())
                } else sc.getMethod("getInternalDisplayToken").invoke(null)
                powerMethod = sc.getMethod("setDisplayPowerMode", IBinder::class.java, Int::class.javaPrimitiveType)
                displayToken = token as IBinder
            }
            if (powerMethod!!.invoke(null, displayToken, if (dark) 0 else 2) == false) return
            panelDeadline = if (dark) SystemClock.elapsedRealtime() + 15000 else 0L
        } catch (_: Throwable) { }
    }

    private fun handleCommand(cmd: String, out: DataOutputStream) {
        if (cmd.isEmpty()) return
        if (cmd == "Q") {
            running = false
            setPanel(false)
            return
        }
        val parts = cmd.split(' ')
        when (parts[0]) {
            "T" -> {
                if (parts.size < 4) return
                val act = parts[1].toIntOrNull() ?: return
                val x = parts[2].toFloatOrNull() ?: return
                val y = parts[3].toFloatOrNull() ?: return
                injectTouch(act, x, y)
            }
            "S" -> {
                if (parts.size < 4) return
                val x = parts[1].toFloatOrNull() ?: return
                val y = parts[2].toFloatOrNull() ?: return
                val dy = parts[3].toFloatOrNull() ?: return
                injectScrollSwipe(x, y, dy)
            }
            "C" -> {
                val code = parts.getOrNull(1)?.toIntOrNull() ?: return
                if (code !in 32..126) return
                val map = android.view.KeyCharacterMap.load(android.view.KeyCharacterMap.VIRTUAL_KEYBOARD)
                val events = map.getEvents(charArrayOf(code.toChar())) ?: return
                try {
                    for (ev in events) injectMethod?.invoke(inputMgrObj, ev, 0)
                } catch (_: Exception) { }
            }
            "D" -> {
                val dark = parts.getOrNull(1) == "1"
                val wasDark = panelDeadline != 0L
                setPanel(dark)
                if (dark != (panelDeadline != 0L)) {
                    sendStatus(out, if (dark) "设备不支持熄屏投屏" else "恢复屏幕失败，请按手机电源键")
                } else if (wasDark != dark) {
                    sendStatus(out, if (dark) "手机面板已关闭，手机仍处于原锁定状态" else "手机面板已恢复")
                }
            }
            "K" -> {
                if (parts.size < 2) return
                val code = parts[1].toIntOrNull() ?: return
                injectKey(code)
            }
            "I" -> {
                val c = activeCodec ?: return
                try {
                    c.setParameters(Bundle().apply { putInt(MediaCodec.PARAMETER_KEY_REQUEST_SYNC_FRAME, 0) })
                } catch (_: Throwable) {
                }
            }
            "B" -> {
                if (parts.size < 2) return
                val bps = parts[1].toIntOrNull()?.coerceIn(500_000, H264_BITRATE) ?: return
                targetBps = bps
                jpegQuality = MirrorQuality.jpeg(bps)
                val c = activeCodec ?: return
                try {
                    c.setParameters(Bundle().apply { putInt(MediaCodec.PARAMETER_KEY_VIDEO_BITRATE, bps) })
                } catch (_: Throwable) {
                }
            }
        }
    }

    private fun injectTouch(actionCode: Int, x: Float, y: Float) {
        val now = SystemClock.uptimeMillis()
        val motionAction = when (actionCode) {
            0 -> {
                lastDownTime = now
                MotionEvent.ACTION_DOWN
            }
            1 -> MotionEvent.ACTION_MOVE
            else -> MotionEvent.ACTION_UP
        }
        val downTime = if (lastDownTime > 0L) lastDownTime else now
        val mgr = inputMgrObj
        val m = injectMethod
        if (mgr != null && m != null) {
            try {
                val ev = MotionEvent.obtain(downTime, now, motionAction, x, y, 0)
                ev.source = InputDevice.SOURCE_TOUCHSCREEN
                m.invoke(mgr, ev, 0)
                ev.recycle()
                return
            } catch (_: Throwable) {
            }
        }
        if (motionAction == MotionEvent.ACTION_UP) {
            try {
                Runtime.getRuntime().exec(arrayOf("input", "tap", x.roundToInt().toString(), y.roundToInt().toString()))
            } catch (_: Exception) {}
        }
    }

    private fun injectScrollSwipe(x: Float, y: Float, deltaY: Float) {
        val mgr = inputMgrObj
        val m = injectMethod
        val dist = deltaY * (screenH * 0.12f)
        val endY = (y + dist).coerceIn(20f, (screenH - 20).toFloat())
        if (mgr != null && m != null) {
            try {
                val t0 = SystemClock.uptimeMillis()
                val down = MotionEvent.obtain(t0, t0, MotionEvent.ACTION_DOWN, x, y, 0)
                down.source = InputDevice.SOURCE_TOUCHSCREEN
                m.invoke(mgr, down, 0)
                down.recycle()

                val steps = 4
                for (i in 1..steps) {
                    val frac = i / steps.toFloat()
                    val cy = y + (endY - y) * frac
                    val ti = t0 + i * 12L
                    val mv = MotionEvent.obtain(t0, ti, MotionEvent.ACTION_MOVE, x, cy, 0)
                    mv.source = InputDevice.SOURCE_TOUCHSCREEN
                    m.invoke(mgr, mv, 0)
                    mv.recycle()
                }
                val tEnd = t0 + 60L
                val up = MotionEvent.obtain(t0, tEnd, MotionEvent.ACTION_UP, x, endY, 0)
                up.source = InputDevice.SOURCE_TOUCHSCREEN
                m.invoke(mgr, up, 0)
                up.recycle()
                return
            } catch (_: Throwable) {
            }
        }
        try {
            Runtime.getRuntime().exec(
                arrayOf("input", "swipe", x.roundToInt().toString(), y.roundToInt().toString(), x.roundToInt().toString(), endY.roundToInt().toString(), "120")
            )
        } catch (_: Exception) {}
    }

    private fun injectKey(keyCode: Int) {
        val mgr = inputMgrObj
        val m = injectMethod
        if (mgr != null && m != null) {
            try {
                val now = SystemClock.uptimeMillis()
                val down = KeyEvent(now, now, KeyEvent.ACTION_DOWN, keyCode, 0)
                val up = KeyEvent(now, now, KeyEvent.ACTION_UP, keyCode, 0)
                m.invoke(mgr, down, 0)
                m.invoke(mgr, up, 0)
                return
            } catch (_: Throwable) {
            }
        }
        try {
            Runtime.getRuntime().exec(arrayOf("input", "keyevent", keyCode.toString()))
        } catch (_: Exception) {}
    }
}
