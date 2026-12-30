namespace BtProximity.Service;

public sealed class ServiceConfig
{
    /// <summary>要监控的已配对设备名(不区分大小写)。与 DeviceAddress 二选一,优先地址。</summary>
    public string? DeviceName { get; set; }
    /// <summary>蓝牙地址,十六进制,如 B85384D36DD8。</summary>
    public string? DeviceAddress { get; set; }
    public double AwayAfterSeconds { get; set; } = 15;
    public double PresentAfterSeconds { get; set; } = 1;
    /// <summary>总开关:离开时是否锁屏。</summary>
    public bool LockEnabled { get; set; } = true;
    /// <summary>只记日志,不真正锁屏(调试用)。</summary>
    public bool DryRun { get; set; } = false;
    /// <summary>检测源: "classic"(经典蓝牙) / "ble"(BLE 挑战应答) / "p2p"(Wi-Fi Direct TCP) / "hybrid"(P2P 优先 + BLE 回退)。</summary>
    public string Source { get; set; } = "auto";
    /// <summary>P2P / Wi-Fi Direct 目标 IP 或主机名(如 192.168.49.1)。留空或填 "auto" 则自动发现手机 IP。</summary>
    public string? P2pHost { get; set; }
    /// <summary>P2P TCP 挑战应答端口(默认 47821)。</summary>
    public int P2pPort { get; set; } = 47821;
    /// <summary>P2P 轮询间隔(秒)。</summary>
    public double P2pPollSeconds { get; set; } = 1.5;
    /// <summary>P2P 单次 TCP 挑战超时(秒)。</summary>
    public double P2pTimeoutSeconds { get; set; } = 2.0;
    /// <summary>BLE 挑战轮询间隔(秒)。</summary>
    public double BlePollSeconds { get; set; } = 5;
    /// <summary>BLE 单次扫描超时(秒)。</summary>
    public double BleScanTimeoutSeconds { get; set; } = 4;
    /// <summary>BLE 应答是否要求手机处于解锁状态。</summary>
    public bool BleRequireUnlocked { get; set; } = false;
    /// <summary>是否启用 RSSI 平滑与迟滞过滤。</summary>
    public bool UseRssiFilter { get; set; } = false;
    /// <summary>RSSI 指数平滑系数 (0,1]。</summary>
    public double RssiAlpha { get; set; } = 0.3;
    /// <summary>RSSI Near 门限(dBm),>= 该值进入 Near。</summary>
    public double RssiNearThreshold { get; set; } = -65;
    /// <summary>RSSI Far 门限(dBm),<= 该值进入 Far。</summary>
    public double RssiFarThreshold { get; set; } = -80;
    /// <summary>是否启用面向 Credential Provider 的命名管道 IPC 服务。</summary>
    public bool IpcEnabled { get; set; } = false;
    /// <summary>命名管道名称(不含 \\.\pipe\ 前缀)。</summary>
    public string IpcPipeName { get; set; } = "BtProximity.Ipc.v1";
    /// <summary>允许连接的对端进程名(默认 LogonUI.exe)。</summary>
    public string? IpcRequireProcessName { get; set; } = "LogonUI.exe";
    /// <summary>是否启用远程遥控 TCP 服务(手机/手表发指令查询状态、立即锁屏、临时保持15分钟)。</summary>
    public bool RemoteControlEnabled { get; set; } = true;
    /// <summary>RSSI 持续低于远距阈值或链路即将断开时提前锁屏并回传锁屏回执。</summary>
    public bool PreDisconnectLockEnabled { get; set; } = true;

    /// <summary>远程遥控 TCP 监听端口(默认 47822)。</summary>
    public int RemoteControlPort { get; set; } = 47822;
    /// <summary>防中继开关: 在 hybrid 模式下即使 P2P TCP 认证成功，也同时要求 BLE 近场认证通过(防止局域网/Wi-Fi 远程中继)。</summary>
    public bool HybridRequireNearBle { get; set; } = false;
    /// <summary>离座自动锁屏时自动暂停电脑正在播放的媒体。</summary>
    public bool PauseMediaOnAwayLock { get; set; } = false;
    /// <summary>靠近解锁时自动恢复之前暂停的电脑媒体。</summary>
    public bool ResumeMediaOnPresentUnlock { get; set; } = false;
    /// <summary>收到手机验证码通知时自动提取并写入电脑剪贴板。</summary>
    public bool AutoCopyOtpToClipboard { get; set; } = true;
    /// <summary>Wi-Fi 安全围栏：仅当电脑或手机处于指定 Wi-Fi SSID（逗号分隔）时允许自动解锁；留空不限制。</summary>
    public string? TrustedWifiSsids { get; set; }
    /// <summary>靠近解锁（Away -> Present）后在活动用户桌面会话自动执行的程序或脚本。</summary>
    public string? OnPresentUnlockCommand { get; set; }
}
