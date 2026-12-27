# 小米(HyperOS/MIUI)保活与蓝牙行为

## App 需引导用户设置
1. 自启动:设置 → 应用 → 权限 → 自启动,打开
2. 省电策略:应用信息 → 省电策略 → 无限制
3. 锁定后台:最近任务里下拉卡片点锁形图标
4. 通知权限:前台服务常驻通知不能关
5. 电池优化白名单:`ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`
6. 后台弹出界面、锁屏显示:按需开启
7. 关闭"省电模式"/"超级省电"
8. 不推荐:关闭 MIUI 优化

自启动页面 Intent:`com.miui.securitycenter/com.miui.permcenter.autostart.AutoStartManagementActivity`。各版本可能不同,需 try/catch 并回退到应用详情页。

## 蓝牙行为
- 经典蓝牙:无活动 profile(A2DP/HFP/PAN)时,Windows 常只显示"已配对"而非"已连接",阶段 0 实验 1 很可能失败。
- 经典蓝牙 MAC 固定;BLE 广播地址会轮换,用 Service UUID 或配对后的 GATT 连接识别。
- 息屏后小米可能限制后台广播;前台服务 + 白名单通常稳定,需实测息屏 30 分钟以上的广播间隔。
- 手机解锁状态:`KeyguardManager.isDeviceLocked`。

## 对计划的影响
- 主路线倾向 BLE GATT + App;阶段 0 验证不稳即切换。
- 新增验证:息屏+锁屏+口袋 1 小时,统计广播丢失率。
- BLE 监督超时一般 2–6 秒,N 取 10–15 秒。

## 实测兼容性问题:与小米妙享互联(`MiPcContinuityService` / `lyra`)冲突(2026-12-13)
- 现象:在 HyperOS 测试机上,PC 端 `MiPcContinuityService` / `micont_service` 运行时,手机端 `lyra-BleGattServer` 会在同一条 LE GATT 链路上积压未完成的 `RequestContext`,导致 `BtProximity` 持续报 `订阅应答特征超时` / `获取 GATT 服务超时`。
- 实测验证:停止 PC 端 `MiPcContinuityService`、`micont_service` 并重启手机蓝牙(清除死锁的 `RequestContext`)后,立刻恢复 `BLE 认证通过 (88ms / 167ms)` → `Away -> Present`。
- 共存方案:
  - 短期:使用 `BtProximity` 时停用小米妙享互联。
  - 长期:新增不抢 BLE GATT 的独立传输层(经典蓝牙 RFCOMM 双向挑战,或无连接 BLE 滚动 HMAC 广播)。
