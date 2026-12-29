package com.btproximity

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.key
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

internal data class GuideTopic(val anchor: String, val title: String, val instructions: String)

internal val pageGuideTopics = linkedMapOf(
    "Home" to listOf(
        GuideTopic("service", "首次连接与服务状态",
            "1. 先在「配对」扫码，再回总览启动服务，按系统提示授予蓝牙权限。\n" +
            "2. 两端接入同一个可互访的 Wi-Fi，确认电脑运行 SynoConnect。若未发现电脑，在右上角填写电脑当前的 WLAN IPv4。\n" +
            "3. 发现地址只表示有连接目标。用遥控锁屏或剪贴板手动同步验证实际连接。"),
        GuideTopic("remote", "靠近保护与手动遥控",
            "1. 在 Windows「规则」用演练模式先验证离开检测，再启用自动锁屏。自动或遥控解锁需要先配置 Windows 解锁组件与 IPC。\n" +
            "2. 在总览点「查询状态」。未连上局域网时会尝试附近蓝牙，需要双端升级、开启蓝牙并运行手机在场服务。回执显示本次通道。\n" +
            "3. 先测试锁屏，再试解锁。每次手动解锁都需通过手机系统验证。若显示结果未确认，请先查看电脑状态。提示「IPC 未就绪」时回电脑检查解锁配置。"),
        GuideTopic("clip", "双向文字剪贴板",
            "Windows 打开剪贴板同步。在手机总览分别点发送与拉取，用普通短文本验证两个方向。确认手动功能可用后，再到设置开启自动同步；手机在后台读不到剪贴板时，可使用前台操作或按需配置中继。配对串不会同步。"),
    ),
    "Interconnect" to listOf(
        GuideTopic("file", "文件与链接互传",
            "1. Windows 先开启「设备互联通道」。从手机互联页选文件或从其它应用分享，多台电脑在线时先确认目标。\n" +
            "2. Windows 可选文件或拖放到发送区。等待手机保存确认，到手机下载目录查看接收文件。\n" +
            "3. 链接可双向推送。手机在后台时，可从收到的通知打开链接。"),
        GuideTopic("mirror", "屏幕投屏与电脑反控",
            "在互联页启动投屏，按手机弹窗授予屏幕采集权限，然后在电脑打开投屏窗口。高级反控取决于手机的系统权限与模式；仅需要鼠标功能时，在手机设置打开无线触控板。"),
        GuideTopic("media", "媒体与音量控制",
            "电脑运行互联通道后，手机可发送播放、暂停、上一曲、下一曲和音量指令。媒体键控制 Windows 当前响应的播放器，可先在电脑播放一次再测试。"),
        GuideTopic("notify", "应用通知镜像",
            "1. 打开「转发手机通知到电脑」，再到「系统通知使用权设置」授权 SynoConnect 通知镜像。\n" +
            "2. 看到「监听服务已连接」后发测试通知。测试成功后，再让目标应用产生一条普通通知。\n" +
            "3. 已授权但未绑定时点「重连监听」。如果发送成功但没看到横幅，请查看 Windows 通知中心及免打扰设置。"),
        GuideTopic("pad", "无线触控板和快捷宏",
            "滑动触控区域移动鼠标，轻触是左键、长按是右键。也可使用独立的左右键、滚动和快捷宏按钮。请保持页面打开，并确认目标是当前配对电脑。"),
        GuideTopic("wake", "查找电脑与远程开机",
            "电脑在线时可让它响铃。远程开机需要电脑和网卡支持 Wake-on-LAN，并正确填写目标 MAC。先确认 BIOS/UEFI 和网卡允许唤醒。"),
        GuideTopic("auto", "截屏和来电音量",
            "截屏推送需要授予照片访问权限。来电时降低电脑音量需要手机状态权限，并保持电脑互联通道运行。"),
        GuideTopic("desktop", "LocalSend 接收",
            "在 Windows 互联页启用 LocalSend 接收。手机使用官方 LocalSend，在同一局域网内选择 SynoConnect 并发送。此路径和 SynoConnect 配对互传分别测试。"),
    ),
    "Pair" to listOf(
        GuideTopic("pair", "扫码或粘贴配对串",
            "1. 在 Windows「配对」页显示二维码，手机扫码后查看当前绑定的电脑。\n" +
            "2. 不方便扫码时，可将备用配对串粘贴到本页。配对串和二维码含密钥，请勿发到群聊或公开截图。\n" +
            "3. 扫码成功表示密钥已保存，局域网是否互通仍需到总览实测。"),
        GuideTopic("pcs", "多电脑档案与重新绑定",
            "给电脑档案命名，方便从列表手动切换。切换后核对目标 IP。Windows 生成新配对码会替换旧密钥，此前绑定的手机需扫新码。从手机解绑时，应用会先尝试通知在线电脑，并显示对端是否确认。"),
        GuideTopic("key", "可选的硬件公钥配对",
            "在手机生成或导出 v2 硬件公钥，再导入 Windows 配对页的「协议 v2」板块。公钥和普通配对串用途不同，应粘贴到对应输入框。"),
    ),
    "Settings" to listOf(
        GuideTopic("theme", "外观",
            "可以跟随系统，也可以单独选择浅色或深色主题。"),
        GuideTopic("security", "安全、后台服务与省电限制",
            "1. 按需调整开机启动、P2P 通道和仅手机解锁时响应。Windows 选择 P2P 或混合源时，手机也要打开 P2P。\n" +
            "2. 息屏后经常断连时，检查蓝牙权限和电池优化；小米或 HyperOS 可在系统设置核对自启动与省电权限。\n" +
            "3. 低电量保护可在电量低于设定值时暂停电脑离开锁屏，避免手机关机引发误锁。"),
        GuideTopic("permission", "权限与后台保活",
            "在这里检查蓝牙、通知权限和电池优化。如果息屏后断连，请检查系统是否允许后台运行。"),
        GuideTopic("root", "可选增强",
            "基础功能无需 Root。仅在需要增强功能且了解授权范围时启用。"),
        GuideTopic("about", "检查更新、关于与重看教程",
            "可向配对电脑检查局域网更新，也可查询 GitHub 版本。「关于」提供版本信息和完整功能教程。设置里还能重走初次设置向导。"),
    ),
)

@Composable
internal fun FeatureGuideDialog(
    title: String,
    topics: List<GuideTopic>,
    onClose: () -> Unit,
    canSkip: Boolean = false,
) {
    if (topics.isEmpty()) return
    var stepIndex by rememberSaveable(title, topics.size) { mutableIntStateOf(0) }
    val current = topics[stepIndex.coerceIn(0, topics.lastIndex)]
    val isLast = stepIndex >= topics.lastIndex

    AlertDialog(
        onDismissRequest = onClose,
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = "$title · 第 ${stepIndex + 1} / ${topics.size} 步",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(current.title, fontWeight = FontWeight.SemiBold)
            }
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                LinearProgressIndicator(
                    progress = { (stepIndex + 1f) / topics.size },
                    modifier = Modifier.fillMaxWidth(),
                )
                key(stepIndex) {
                    Text(
                        current.instructions,
                        modifier = Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState()),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
        },
        confirmButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                if (stepIndex > 0) {
                    TextButton(onClick = { stepIndex-- }) { Text("上一步") }
                }
                Button(
                    onClick = {
                        if (isLast) onClose() else stepIndex++
                    },
                ) {
                    Text(if (isLast) (if (canSkip) "完成" else "关闭") else "下一步")
                }
            }
        },
        dismissButton = {
            if (canSkip) TextButton(onClick = onClose) { Text("跳过教程") }
        },
    )
}
