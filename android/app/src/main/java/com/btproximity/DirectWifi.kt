package com.btproximity

import android.content.Context
import android.net.*
import android.net.wifi.WifiNetworkSpecifier
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.mutableStateOf
import java.net.Socket

internal object DirectWifi {
    private val pattern = Regex("SCW1:(DIRECT-[A-F0-9]{2}-Syno-[A-F0-9]{8}):([A-F0-9]{32})")
    fun accepts(code: String) = pattern.matches(code)
    val status = mutableStateOf("")
    val active = mutableStateOf(false)
    private data class Route(val network: Network, val ip: String, val binding: KeyVault.BindingSnapshot, val ctx: Context)
    @Volatile private var route: Route? = null
    @Volatile private var release: (() -> Unit)? = null

    fun host(ctx: Context): String? {
        val r = route ?: return null
        if (KeyVault.isBindingCurrent(ctx, r.binding)) return r.ip
        Handler(Looper.getMainLooper()).post { if (route === r) stop("配对已更改，直连已断开") }
        return null
    }

    fun bind(socket: Socket, host: String) {
        val r = route ?: return
        if (host == r.ip) {
            check(KeyVault.isBindingCurrent(r.ctx, r.binding)) { "直连配对已变化" }
            r.network.bindSocket(socket)
        }
    }

    fun bind(socket: java.net.DatagramSocket, host: String) {
        val r = route ?: return
        if (host == r.ip) {
            check(KeyVault.isBindingCurrent(r.ctx, r.binding)) { "直连配对已变化" }
            r.network.bindSocket(socket)
        }
    }

    fun stop(message: String = "已断开，恢复常规连接") {
        route = null
        val close = release
        release = null
        active.value = false
        status.value = message
        close?.invoke()
    }

    fun start(context: Context, code: String) {
        if (Build.VERSION.SDK_INT < 29) return
        val match = pattern.matchEntire(code) ?: return
        val ctx = context.applicationContext
        val binding = KeyVault.captureBindingSnapshot(ctx) ?: return stop("请先配对电脑")
        stop("请在系统弹窗中确认连接，可能暂时断开原 Wi-Fi")
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val main = Handler(Looper.getMainLooper())
        lateinit var token: () -> Unit
        val cb = object : ConnectivityManager.NetworkCallback() {
            var probing = false
            override fun onAvailable(network: Network) {
                if (release !== token || probing) return
                probing = true
                status.value = "正在验证已配对电脑…"
                kotlin.concurrent.thread(name = "DirectWifiVerify") {
                    var ip: String? = null
                    for (attempt in 1..5) {
                        if (release !== token) return@thread
                        ip = runCatching { KeyVault.discoverPcIpThrottledForBinding(ctx, binding,
                            minIntervalMs = 0, directNetwork = network) }.getOrNull()
                        if (ip != null) break
                        Thread.sleep(400)
                    }
                    val address = ip
                    main.post {
                        if (release !== token) return@post
                        if (address == null || !KeyVault.isBindingCurrent(ctx, binding)) {
                            stop("未验证到当前电脑。请检查配对、电脑遥控服务和 UDP 47822。")
                        } else {
                            route = Route(network, address, binding, ctx)
                            status.value = "已验证配对电脑 · Wi-Fi 直连 $address"
                        }
                    }
                }
            }
            override fun onLost(network: Network) {
                if (release === token) stop("直连已断开，恢复常规连接")
            }
            override fun onUnavailable() {
                if (release === token) stop("未连接，请检查 Wi-Fi、定位开关和电脑二维码")
            }
        }
        token = { runCatching { cm.unregisterNetworkCallback(cb) }; Unit }
        release = token
        active.value = true
        try {
            val spec = WifiNetworkSpecifier.Builder().setSsid(match.groupValues[1])
                .setWpa2Passphrase(match.groupValues[2]).build()
            val request = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).setNetworkSpecifier(spec).build()
            cm.requestNetwork(request, cb, main, 60000)
        } catch (_: Exception) { stop("无法请求直连，请检查附近设备权限及 Wi-Fi 支持") }
    }
}
