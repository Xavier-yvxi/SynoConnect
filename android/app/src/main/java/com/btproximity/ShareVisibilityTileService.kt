package com.btproximity

import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Android 状态栏快捷设置磁贴：一键切换「Syno互传」设备可见性
 * （仅自己 -> 所有人可见 10 分钟 -> 关闭）。
 */
class ShareVisibilityTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        SynoShareManager.cycleVisibility(applicationContext)
        refreshTile()
    }

    private fun refreshTile() {
        val tile = qsTile ?: return
        val (mode, remSec) = SynoShareManager.getVisibility(applicationContext)
        tile.label = "互传可见性"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (mode) {
                ShareVisibility.SELF_ONLY -> "仅自己"
                ShareVisibility.EVERYONE_10MIN -> "所有人 ${maxOf(1, (remSec + 59) / 60)}分"
                ShareVisibility.OFF -> "已关闭"
            }
        }
        tile.state = when (mode) {
            ShareVisibility.EVERYONE_10MIN -> Tile.STATE_ACTIVE
            ShareVisibility.SELF_ONLY, ShareVisibility.OFF -> Tile.STATE_INACTIVE
        }
        tile.updateTile()
    }
}
