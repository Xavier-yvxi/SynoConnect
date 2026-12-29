package com.btproximity

import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.aware.WifiAwareManager
import android.os.Build

internal data class AndroidTransportCapabilities(
    val bluetooth6Supported: Boolean,
    val wifiAwareSupported: Boolean,
    val bluetoothLabel: String,
) {
}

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
