# 协议规格 v1

PC 端(C#)与 Android 端(Kotlin)必须按本文实现。参考实现与测试向量见 `src/Protocol` 与 `tests/Protocol.Tests`。

## 1. 配对

1. PC 配置工具生成 `K`(32 字节随机密钥)与 `pcId`(16 字节随机数)。
2. 屏幕显示二维码:`btp1:` + Base64Url(`ver(1)=1 | pcId(16) | K(32)`)。二维码只在本地屏幕上显示,不经过网络。
3. 手机扫码,把 `K` 作为 HMAC-SHA256 密钥导入 **Android Keystore**(`KeyProperties.PURPOSE_SIGN`,不可导出),并保存 `pcId`。扫码完成后内存中的 `K` 清零。
4. PC 端把 `K` 用 DPAPI(机器范围)加密保存,文件 ACL 仅 SYSTEM 与 Administrators。
5. 吊销:PC 删除 `K` 或手机删除密钥即失效;换新密钥需重新配对。
6. 二维码即密钥,显示期间应遮挡旁人视线;配对完成立刻关闭。

## 2. BLE GATT

手机为 Peripheral(Android 前台服务),PC 为 Central。

| 项 | 值 |
|---|---|
| Service UUID | `b7d1a0c2-5e3f-4a6b-9c8d-1f2e3a4b5c6d`(项目固定,配对后以此识别,不依赖 MAC) |
| Challenge 特征 | `...5c6e`,Write(无响应写) |
| Response 特征 | `...5c6f`,Notify |

BLE 随机地址会轮换,PC 通过 Service UUID 扫描匹配,首次连接后缓存 GATT 句柄。RSSI 在连接期间由 PC 周期读取。

## 3. 挑战应答

**Challenge**(PC → 手机,25 字节):`ver(1)=1 | nonce(16) | ts(8, 大端, Unix 毫秒)`

**Response**(手机 → PC,34 字节):`ver(1)=1 | flags(1) | mac(32)`
- `flags` bit0 = 手机当前已解锁(`KeyguardManager.isDeviceLocked == false`),其余位为 0。
- `mac = HMAC-SHA256(K, "BTP1-RESP" | pcId(16) | challenge(25) | flags(1))`,`"BTP1-RESP"` 为 ASCII。

**手机侧**
- 校验 `ver==1`、长度为 25,否则丢弃。
- 配置了"仅解锁时响应"且手机锁定:不响应。
- 不校验 `ts`(手机时钟不可信),但 `ts` 参与 MAC。

**PC 侧**
- 每次随机生成 nonce,记录发出时间。
- 5 秒内必须收到响应,超时视为失败。
- 校验 `ver`、长度、MAC(常量时间比较)。
- 每个 nonce 只能验证一次(防重放),验证后立即作废。
- 配置要求手机解锁时,`flags` bit0 必须为 1。
- 验证通过才算"本人在附近"。

## 4. PC 内部 IPC(命名管道)

帧格式(所有整数大端):

```
ver(1)=1 | type(1) | seq(4) | ts(8, Unix 毫秒) | len(2) | payload(len) | mac(32)
mac = HMAC-SHA256(ipcKey, 前面所有字节)
```

| type | 名称 | 方向 |
|---|---|---|
| 1 | DEVICE_NEAR | 服务 → CP |
| 2 | DEVICE_AWAY | 服务 → CP |
| 3 | STATUS | 双向 |
| 4 | HEARTBEAT | 双向 |

接收方规则:
- MAC 必须通过(常量时间比较)。
- `ts` 与本机时间相差不超过 5 秒。
- `seq` 必须严格大于该发送方上一条已接受的 `seq`(每次管道连接重新计)。
- payload 最大 1024 字节。
- 任一条件不满足:丢弃,不回应,记录日志(不含密钥与载荷)。

`ipcKey` 由服务在安装时随机生成,与 `K` 不同,存于只有 SYSTEM 和 Administrators 可读的位置。

管道 ACL:只授予 SYSTEM 与 Administrators 完全访问。CP 运行在 LogonUI 的 SYSTEM 进程内,可以连接。服务端用 `GetNamedPipeClientProcessId` 校验对端进程,是否为 `LogonUI.exe`。

## 5. 安全说明

- 防重放:nonce 一次性 + 5 秒窗口 + MAC 绑定 pcId 与挑战。
- 中继攻击:本协议不能单独防御,靠"手机已解锁"标志、RSSI 距离门限、可选 PIN 二次确认来降低。
- 手机被盗:要求手机解锁才响应;丢失后在 PC 端删除 `K`。
- 自动解锁默认关闭,开启需用户明确确认风险。

## 6. 协议 v2（BTP2：非对称 ECDSA P-256）

为消除「PC 端对称密钥文件被拖走即可伪造手机响应」的风险，协议 v2 使用非对称硬件密钥：

- **私钥位置**：在手机 **Android Keystore**（优先 **StrongBox**，不支持时自动回退 **TEE**）内生成 `secp256r1`（P-256）密钥对，私钥**永不离开手机硬件**。
- **公钥导出**：`btp2pub:` + Base64Url(`ver(1)=2 | pcId(16) | spkiLen(2, 大端) | spkiDer`)，PC 端仅保存公钥。
- **Challenge**（PC → 手机，25 字节）：`ver(1)=2 | nonce(16) | ts(8, 大端, Unix 毫秒)`
- **Response**（手机 → PC，变长 ≤ 75 字节）：`ver(1)=2 | flags(1) | sigLen(1) | derSig(sigLen)`
  - 签名算法：`ECDSA-SHA256`（RFC 3279 DER 编码）。
  - 签名原文：`"BTP2-RESP" | pcId(16) | challenge(25) | flags(1)`。
- **参考实现与测试**：
  - PC：`src/Protocol/AsymmetricChallengeProtocol.cs`、`tests/Protocol.Tests/AsymmetricChallengeTests.cs`
  - Android：`android/app/src/main/java/com/btproximity/EcdsaKeyVault.kt`、`android/app/src/test/java/com/btproximity/EcdsaProtocolTest.kt`
