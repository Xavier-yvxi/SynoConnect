package com.btproximity

import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.aware.WifiAwareManager
import android.os.Build

internal enum class TransportTier(val label: String) {
    BLUETOOTH_6("蓝牙 6.0"),
    WIFI_AWARE_NAN("Wi-Fi Aware (NAN)"),
    WIFI_DIRECT("Wi-Fi Direct"),
    LAN("局域网"),
    BLE("普通 BLE"),
}

internal data class TransportAttempt<T>(
    val ok: Boolean,
    val tier: TransportTier,
    val value: T? = null,
    val stopFallback: Boolean = false,
)

internal object TransportChain {
    val orderedTiers: List<TransportTier> = listOf(
        TransportTier.BLUETOOTH_6,
        TransportTier.WIFI_AWARE_NAN,
        TransportTier.WIFI_DIRECT,
        TransportTier.LAN,
        TransportTier.BLE,
    )

    fun buildFallbackOrder(
        bluetooth6Supported: Boolean,
        wifiAwareSupported: Boolean,
        wifiDirectActive: Boolean,
        lanAvailable: Boolean,
        bleAvailable: Boolean,
    ): List<TransportTier> = buildList(5) {
        if (bluetooth6Supported) add(TransportTier.BLUETOOTH_6)
        if (wifiAwareSupported) add(TransportTier.WIFI_AWARE_NAN)
        if (wifiDirectActive) add(TransportTier.WIFI_DIRECT)
        if (lanAvailable) add(TransportTier.LAN)
        if (bleAvailable) add(TransportTier.BLE)
    }

    fun <T> executeWithFallback(
        tiers: List<TransportTier> = orderedTiers,
        attempt: (TransportTier) -> TransportAttempt<T>?,
    ): TransportAttempt<T>? {
        var lastFailure: TransportAttempt<T>? = null
        for (tier in tiers) {
            val res = attempt(tier) ?: continue
            if (res.ok || res.stopFallback) return res
            lastFailure = res
        }
        return lastFailure
    }
}

internal data class AndroidTransportCapabilities(
    val bluetooth6Supported: Boolean,
    val wifiAwareSupported: Boolean,
    val bluetoothLabel: String,
)

internal object TransportCapabilityDetector {
    fun detect(context: Context): AndroidTransportCapabilities {
        val pm = context.packageManager
        val bt6 = detectBluetooth6(context, pm)
        val nan = detectWifiAware(context, pm)
        val btLabel = if (bt6) "≥ 6.0 (Channel Sounding)" else "未确认"
        return AndroidTransportCapabilities(
            bluetooth6Supported = bt6,
            wifiAwareSupported = nan,
            bluetoothLabel = btLabel,
        )
    }

    private fun detectBluetooth6(context: Context, pm: PackageManager): Boolean {
        if (Build.VERSION.SDK_INT < 35) return false
        if (runCatching { pm.hasSystemFeature("android.hardware.bluetooth_le.channel_sounding") }.getOrDefault(false)) {
            return true
        }
        return runCatching {
            val adapter = context.getSystemService(BluetoothManager::class.java)?.adapter ?: return false
            val m = adapter.javaClass.getMethod("isLeChannelSoundingSupported")
            m.invoke(adapter) as? Boolean ?: false
        }.getOrDefault(false)
    }

    private fun detectWifiAware(context: Context, pm: PackageManager): Boolean {
        if (Build.VERSION.SDK_INT < 26) return false
        if (!runCatching { pm.hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE) }.getOrDefault(false)) {
            return false
        }
        return runCatching {
            context.getSystemService(WifiAwareManager::class.java)?.isAvailable == true
        }.getOrDefault(false)
    }
}
