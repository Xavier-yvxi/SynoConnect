using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace BtProximity.App;

public sealed partial class MainWindow
{
    static readonly Dictionary<string, (string Glyph, string Title, string Body)> PageGuideDefinitions = new(StringComparer.OrdinalIgnoreCase)
    {
        ["overview"] = ("\uE80F", "总览与首次连接",
            """
            1. 确认「后台服务」正在运行。服务负责检测手机靠近、离开，并处理手机发送的锁屏和解锁命令。
            2. 在「配对」生成二维码并用手机扫码。两端加入同一个可互访的 Wi-Fi，电脑桌面应用保持打开。
            3. 在「连接诊断」查看服务、配对密钥、蓝牙、监听端口和 WLAN 地址。手机找不到电脑时，可手动填写诊断页中的 WLAN IPv4。
            4. 从手机先发一次锁屏，再按「安全与解锁」配置解锁。想重走带操作按钮的设置流程，可点「初次设置」。
            """),
        ["pair"] = ("\uED14", "配对、重新配对与硬件公钥",
            """
            1. 首次使用时生成配对二维码，在手机「配对」页选择扫码。无法扫码时，可在安全渠道内复制备用配对串并在手机粘贴。
            2. 已配对时可重新显示现有二维码。只有需要替换绑定时才生成新密钥，之后请用手机重新扫码。
            3. 二维码和普通配对串包含配对密钥，别将其放进公开截图或群聊。
            4. 可选的 v2 配对使用手机硬件公钥：在 Android 配对页生成或复制公钥，回到 Windows 的「协议 v2」粘贴导入。
            """),
        ["rules"] = ("\uE713", "检测规则、锁屏延迟与防误锁",
            """
            1. 默认使用 P2P + BLE 混合模式，请在手机设置开启 P2P 通道和蓝牙。只需蓝牙检测时可选 BLE 挑战应答。
            2. 将「离开多久后锁屏」调到符合使用习惯的秒数。先开启「演练模式」，离开后查看日志，确认时间合适再正式启用。
            3. RSSI 用于辅助判断距离；开启滤波后，在常用坐姿下校准，再分别测试靠近和离开。若混合模式要求同时校验 BLE，信号不稳定时应重新校准。
            4. 「仅当手机已解锁时才响应挑战」开启后，锁屏手机可能无法通过探测。要在手机锁屏时继续探测，请核对双端设置。
            5. 可以按需设置可信 Wi-Fi、锁屏时暂停媒体、解锁后恢复播放或运行指定程序。保存后逐项测试，便于定位误锁原因。
            """),
        ["security"] = ("\uE72E", "安全设置、靠近解锁与手动解锁",
            """
            1. 保留可用的 Windows 登录方式。在本页点击「一键注册解锁组件」，再填写并保存当前 Windows 账户的解锁凭据。
            2. 确认后台服务、IPC 解锁以及 BLE、P2P 或混合检测源可用。手机手动解锁需通过系统验证。按 Win+L 后，手机需要先离开并达到设定的离开时长，再重新靠近才能自动解锁。也可以在手机上主动解锁。
            手机遥控优先使用局域网。连接失败时会尝试附近蓝牙。请开启双方蓝牙并运行手机在场服务，在手机总览点「查询状态」确认本次使用的通道。
            3. 登录密码变更后需要更新保存的凭据。若不再使用自动解锁，可清除凭据并卸载解锁组件。
            4. 若手机返回「IPC 未就绪」，先查检测源和服务；若已显示发送成功但仍停在锁屏界面，再检查本页组件与凭据状态。
            """),
        ["logs"] = ("\uE9D9", "日志筛选与连接排查",
            """
            1. 按「状态切换」查看锁屏和解锁发生的时间，按「仅异常/报错」查看权限、认证和端口错误。
            2. 重现一次故障后按时间回看对应记录。发现手机 IP、认证成功、收到遥控命令和实际执行成功，是不同阶段。
            3. 没看到有关记录时，切回总览跑连接诊断，再核对手机上的完整错误提示。分享日志前先删掉不想公开的地址、文件名或通知内容。
            """),
        ["clipboard"] = ("\uE8C8", "文字、截图与验证码剪贴板",
            """
            1. 两端完成配对并连同一局域网。在电脑启用剪贴板同步；在手机总览先试手动发送或拉取一段普通文字。
            2. 手动同步成功后，再开启手机自动同步。Android 后台读取剪贴板受系统限制，必要时在前台操作或配置快捷磁贴、中继。
            3. 要发送手机截屏，在手机设置打开截屏自动推送并按提示授权照片访问；在电脑核对相应接收设置。
            4. 配对串会被拦截。要使用验证码自动复制，请先开通通知镜像并确认本页相关设置，测试时使用不会暴露真实账号的内容。
            """),
        ["interconnect"] = ("\uE8AB", "设备互联、文件、通知和投屏",
            """
            1. 开启「设备互联通道」，确认两端同网。发送文件或链接前先选目标手机，只有要广播时才选择全部设备。
            2. 可以从页面选文件，或使用拖放、悬浮投送区和资源管理器右键菜单。文件进待发队列后，由手机领取；看到「已保存」才算对方确认收件。
            3. 手机端「互联」可向电脑发文件或网址，也可控制媒体。测试文件互传时先发小文件，再分别测试两个方向的大文件。
            4. 通知镜像需要在手机打开转发开关并授予系统通知使用权。先发测试通知，再在 Windows 查看互联记录、系统通知中心和免打扰设置。
            5. 点「手机投屏与触控」后按手机提示授权。投屏和高级反控取决于手机的权限与设备支持；无线触控板可在 Android「设置」单独使用。
            6. 「兼容 LocalSend 协议接收文件」用于官方 LocalSend 向这台 Windows 电脑发送。启用后，两端在同一可互访的局域网内从 LocalSend 选择 SynoConnect。
            """),
        ["devices"] = ("", "保存、切换与解绑设备",
            """
            1. 给当前配对保存命名档案，方便区分工作和家用设备。切换档案后，请核对页面显示的当前绑定与目标 IP。
            2. 主设备用于近场锁屏或解锁；在互联页另行选择文件、链接与投屏的目标设备。
            3. 在线列表取决于近期互联活动。设备离线时先确认同网和双方进程在线，再检查是否仍选中了正确设备。
            4. 不再使用旧设备时，选择解除绑定或删除对应档案。Windows 解绑后会尝试通过蓝牙提醒仍在运行的旧手机；手机解绑时会尝试通知在线电脑。需要重新连接时请用当前电脑生成的配对码。
            """),
        ["about"] = ("", "关于、更新与教程索引",
            """
            1. 在「关于」查看桌面版本、配套 Android 版本和项目链接。
            2. 点击「检查更新」查看新版本；如果在排查两端功能问题，先确认两台设备显示的是预计的版本。
            3. 本页的「完整功能教程」可按章节展开；其它页面上方的「查看本页教程」可随时重看当前板块。
            """),
    };

    void BtnReplayPageGuide_Click(object sender, RoutedEventArgs e)
    {
        if (NavView.SelectedItem is NavigationViewItem { Tag: string tag })
            ShowPageGuide(tag);
    }

    async void BtnFullGuide_Click(object sender, RoutedEventArgs e)
    {
        if (_closed || Content.XamlRoot is not { } root) return;
        var sections = new StackPanel { Spacing = 8, MinWidth = 300, MaxWidth = 560 };
        foreach (var (tag, guide) in PageGuideDefinitions)
        {
            sections.Children.Add(new Expander
            {
                Header = guide.Title,
                IsExpanded = tag == "overview",
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Content = new TextBlock { Text = guide.Body, TextWrapping = TextWrapping.Wrap, LineHeight = 22 },
            });
        }

        await new ContentDialog
        {
            XamlRoot = root,
            Title = AppLoc.IsEnglish ? "Complete feature guide" : "完整功能教程",
            CloseButtonText = AppLoc.IsEnglish ? "Close" : "关闭",
            Content = new ScrollViewer { Content = sections, MaxHeight = 430, HorizontalScrollMode = ScrollMode.Disabled },
        }.ShowAsync();
    }
}
