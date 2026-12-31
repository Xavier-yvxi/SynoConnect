package com.btproximity

import android.content.Context
import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.SecretKeySpec

/**
 * 配对密钥存放在 Android Keystore,导入后不可导出。pcId 不是机密,存 SharedPreferences。
 *
 * 每台电脑的 HMAC 密钥按 pcId 存放在独立别名 [pairingKeyAlias] 下，切换「已保存电脑」时
 * 才能使用对应电脑的密钥；旧版本只有单一别名 [ALIAS]，首次使用时绑定到当时的 pcId（迁移）。
 */
object KeyVault {
    private const val ALIAS = "btp_pairing_key"
    private const val ALIAS_PREFIX = "btp_pairing_key_"
    private const val PREF_LEGACY_OWNER = "legacyKeyPcId"
    private const val PREFS = "btp"

    /** 每台电脑独立的 Keystore 别名：btp_pairing_key_<pcId 小写十六进制>。 */
    internal fun pairingKeyAlias(pcId: ByteArray): String {
        require(pcId.size == 16) { "pcId must be 16 bytes" }
        val sb = StringBuilder(ALIAS_PREFIX.length + 32).append(ALIAS_PREFIX)
        for (b in pcId) {
            val v = b.toInt() and 0xFF
            sb.append(HEX[v ushr 4]).append(HEX[v and 0x0F])
        }
        return sb.toString()
    }

    private val HEX = "0123456789abcdef".toCharArray()

    private fun b64(bytes: ByteArray): String =
        android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP)

    /**
     * 返回 [id] 对应电脑的 HMAC 密钥别名；不存在返回 null。
     * 旧版单一别名只归属于一个 pcId（首次调用时记录为当前 pcId），防止切换电脑后误用另一台电脑的密钥。
     */
    private fun resolveKeyAlias(ctx: Context, store: KeyStore, id: ByteArray): String? {
        val perPc = pairingKeyAlias(id)
        if (store.containsAlias(perPc)) return perPc
        if (!store.containsAlias(ALIAS)) return null
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val idB64 = b64(id)
        val owner = prefs.getString(PREF_LEGACY_OWNER, null)
        if (owner == null) {
            prefs.edit().putString(PREF_LEGACY_OWNER, idB64).apply()
            return ALIAS
        }
        return if (owner == idB64) ALIAS else null
    }

    /** 已保存的电脑配置是否仍有可用密钥（可切换）。 */
    @Synchronized
    fun hasKeyForPc(ctx: Context, pcIdB64: String): Boolean = try {
        val id = android.util.Base64.decode(pcIdB64, android.util.Base64.NO_WRAP)
        id.size == 16 && resolveKeyAlias(ctx, ks(), id) != null
    } catch (_: Exception) {
        false
    }

    sealed class V1RespondResult {
        class Success(val response: ByteArray) : V1RespondResult()
        object NotPaired : V1RespondResult()
        object InvalidChallenge : V1RespondResult()
        class Error(val reason: String) : V1RespondResult()
    }

    private fun ks() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    data class BindingSnapshot(
        val pcId: ByteArray,
        val pcIdB64: String,
        val epoch: Long,
        val host: String,
        val savedProfileOnly: Boolean = false,
    )

    private fun nextPairingEpochLocked(prefs: android.content.SharedPreferences): Long =
        prefs.getLong("pairingEpoch", 1L) + 1L

    @Synchronized
    fun captureBindingSnapshot(ctx: Context, explicitHost: String? = null): BindingSnapshot? {
        val id = pcId(ctx) ?: return null
        val store = try { ks() } catch (_: Exception) { return null }
        if (resolveKeyAlias(ctx, store, id) == null) return null
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val ep = prefs.getLong("pairingEpoch", 1L)
        val resolvedHost = explicitHost?.trim()?.takeIf { it.isNotEmpty() } ?: resolvePcIp(ctx).orEmpty()
        return BindingSnapshot(
            pcId = id.copyOf(),
            pcIdB64 = b64(id),
            epoch = ep,
            host = resolvedHost,
        )
    }

    @Synchronized
    fun captureUnbindSnapshot(ctx: Context, profile: SavedPcProfile?): BindingSnapshot? {
        if (profile == null || pcId(ctx)?.let { b64(it) == profile.pcIdB64 } == true)
            return captureBindingSnapshot(ctx, resolvePcIp(ctx) ?: profile?.ip)
        val saved = listSavedPcs(ctx).firstOrNull { it.pcIdB64 == profile.pcIdB64 && !it.unboundByPc }
            ?: return null
        val host = saved.ip?.takeIf { it.isNotBlank() } ?: return null
        if (!hasKeyForPc(ctx, saved.pcIdB64)) return null
        val id = try {
            android.util.Base64.decode(saved.pcIdB64, android.util.Base64.NO_WRAP)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (id.size != 16) return null
        val epoch = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong("pairingEpoch", 1L)
        return BindingSnapshot(id, saved.pcIdB64, epoch, host, savedProfileOnly = true)
    }

    @Synchronized
    fun captureBindingSnapshotForPc(ctx: Context, profile: SavedPcProfile): BindingSnapshot? {
        if (pcId(ctx)?.let { b64(it) == profile.pcIdB64 } == true) {
            return captureBindingSnapshot(ctx, resolvePcIp(ctx) ?: profile.ip)
        }
        val saved = listSavedPcs(ctx).firstOrNull { it.pcIdB64 == profile.pcIdB64 && !it.unboundByPc }
            ?: return null
        if (!hasKeyForPc(ctx, saved.pcIdB64)) return null
        val id = try {
            android.util.Base64.decode(saved.pcIdB64, android.util.Base64.NO_WRAP)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (id.size != 16) return null
        val epoch = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong("pairingEpoch", 1L)
        return BindingSnapshot(id, saved.pcIdB64, epoch, saved.ip.orEmpty(), savedProfileOnly = true)
    }

    @Synchronized
    fun isBindingCurrent(ctx: Context, snapshot: BindingSnapshot): Boolean {
        val ep = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong("pairingEpoch", 1L)
        if (ep != snapshot.epoch) return false
        if (snapshot.savedProfileOnly) {
            return listSavedPcs(ctx).any { it.pcIdB64 == snapshot.pcIdB64 && !it.unboundByPc } &&
                hasKeyForPc(ctx, snapshot.pcIdB64)
        }
        val cur = pcId(ctx) ?: return false
        return MessageDigest.isEqual(cur, snapshot.pcId)
    }

    @Synchronized
    fun getPcInboxSeqForBinding(ctx: Context, snapshot: BindingSnapshot): Long? {
        if (!isBindingCurrent(ctx, snapshot)) return null
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val epKey = "lastPcInboxSeq_ep_${snapshot.epoch}"
        return if (prefs.contains(epKey)) prefs.getLong(epKey, 0L) else prefs.getLong("lastPcInboxSeq", 0L)
    }

    @Synchronized
    fun advancePcInboxSeqForBinding(ctx: Context, snapshot: BindingSnapshot, newSeq: Long): Boolean {
        if (!isBindingCurrent(ctx, snapshot)) return false
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val epKey = "lastPcInboxSeq_ep_${snapshot.epoch}"
        val cur = if (prefs.contains(epKey)) prefs.getLong(epKey, 0L) else prefs.getLong("lastPcInboxSeq", 0L)
        if (newSeq <= cur) return true
        return prefs.edit()
            .putLong(epKey, newSeq)
            .putLong("lastPcInboxSeq", newSeq)
            .commit()
    }

    @Synchronized
    fun isPaired(ctx: Context): Boolean = try {
        val id = pcId(ctx)
        id != null && resolveKeyAlias(ctx, ks(), id) != null
    } catch (_: Exception) {
        false
    }

    @Synchronized
    fun pcId(ctx: Context): ByteArray? = try {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("pcId", null)
            ?.let { android.util.Base64.decode(it, android.util.Base64.NO_WRAP) }
            ?.takeIf { it.size == 16 }
    } catch (_: Exception) {
        null
    }

    @Synchronized
    fun pair(ctx: Context, p: BtpProtocol.Pairing) {
        try {
            require(p.pcId.size == 16 && p.key.size == 32) { "Invalid pairing payload length" }
            val store = ks()
            // 先把旧版单一密钥绑定到当前（旧）pcId，避免它被误认为属于新电脑
            pcId(ctx)?.let { resolveKeyAlias(ctx, store, it) }
            store.setEntry(
                pairingKeyAlias(p.pcId),
                KeyStore.SecretKeyEntry(SecretKeySpec(p.key, "HmacSHA256")),
                KeyProtection.Builder(KeyProperties.PURPOSE_SIGN).build()
            )
            val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val newIdB64 = b64(p.pcId)
            // 同一台电脑重新配对 = 轮换密钥：删除旧版单一别名中属于它的旧密钥
            if (prefs.getString(PREF_LEGACY_OWNER, null) == newIdB64 && store.containsAlias(ALIAS)) {
                store.deleteEntry(ALIAS)
                prefs.edit().remove(PREF_LEGACY_OWNER).apply()
            }
            val nextEpoch = nextPairingEpochLocked(prefs)
            val saved = prefs.edit()
                .putString("pcId", newIdB64)
                .putLong("pairingEpoch", nextEpoch)
                .remove("lastPcIp")
                .remove("manualPcIp")
                .putLong("lastSeenPcClipSeq", 0L)
                .putLong("lastPcInboxSeq", 0L)
                .putLong("lastPcInboxSeq_ep_$nextEpoch", 0L)
                .commit()
            if (!saved) {
                throw IllegalStateException("Failed to persist pcId")
            }
            ProximityService.updateLastPeerIp(null)
            // 自动加入「已绑定电脑列表」，支持一台手机同时绑定家/公司多台电脑而互不覆盖
            ensurePcProfileSavedLocked(ctx, newIdB64, p.computerModel)
        } finally {
            p.key.fill(0) // 无论成功或异常都清零内存中的明文密钥
        }
    }

    @Synchronized
    fun unpair(ctx: Context) {
        val oldId = pcId(ctx)
        // 先同步清除 pcId 与已记忆/手动 PC IP，再删除 Keystore 密钥，防止并发挑战读到 pcId 后遇到缺失密钥
        try {
            val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val nextEpoch = nextPairingEpochLocked(prefs)
            prefs.edit()
                .remove("pcId")
                .putLong("pairingEpoch", nextEpoch)
                .remove("lastPcIp")
                .remove("manualPcIp")
                .putLong("lastPcInboxSeq", 0L)
                .commit()
        } catch (_: Exception) {
        }
        ProximityService.updateLastPeerIp(null)
        if (oldId == null) return
        try {
            val store = ks()
            val perPc = pairingKeyAlias(oldId)
            if (store.containsAlias(perPc)) store.deleteEntry(perPc)
            val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val owner = prefs.getString(PREF_LEGACY_OWNER, null)
            if (store.containsAlias(ALIAS) && (owner == null || owner == b64(oldId))) {
                store.deleteEntry(ALIAS)
                prefs.edit().remove(PREF_LEGACY_OWNER).apply()
            }
        } catch (_: Exception) {
        }
        removeSavedPc(ctx, b64(oldId))
        // 若仍有其它已绑定电脑，自动回切到下一台可用电脑
        val remaining = listSavedPcs(ctx).firstOrNull { !it.unboundByPc && hasKeyForPc(ctx, it.pcIdB64) }
        if (remaining != null) {
            switchToPcProfile(ctx, remaining)
        }
    }

    /** 获取所有已绑定且 Keystore 密钥有效的电脑 pcId 列表（当前活跃电脑优先）。 */
    private fun allBoundPcIdsLocked(ctx: Context): List<ByteArray> {
        val result = ArrayList<ByteArray>()
        val seen = HashSet<String>()
        val cur = pcId(ctx)
        if (cur != null) {
            val k = b64(cur)
            if (seen.add(k)) result.add(cur)
        }
        for (p in listSavedPcs(ctx)) {
            if (p.unboundByPc) continue
            if (!seen.add(p.pcIdB64)) continue
            try {
                val id = android.util.Base64.decode(p.pcIdB64, android.util.Base64.NO_WRAP)
                if (id.size == 16 && resolveKeyAlias(ctx, ks(), id) != null) {
                    result.add(id)
                }
            } catch (_: Exception) {}
        }
        return result
    }

    /** 当检测到另一台已绑定电脑靠近（如从家里走到公司）时，自动无感切换当前活跃电脑。 */
    private fun autoActivateMatchedPcLocked(ctx: Context, matchedPcId: ByteArray) {
        val matchedB64 = b64(matchedPcId)
        val cur = pcId(ctx)
        if (cur != null && MessageDigest.isEqual(cur, matchedPcId)) return
        if (ctx.manualPcIp != null) return
        val profile = listSavedPcs(ctx).firstOrNull { it.pcIdB64 == matchedB64 }
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val nextEpoch = nextPairingEpochLocked(prefs)
        val ed = prefs.edit()
            .putString("pcId", matchedB64)
            .putLong("pairingEpoch", nextEpoch)
            .remove("manualPcIp")
            .putLong("lastSeenPcClipSeq", 0L)
            .putLong("lastPcInboxSeq", 0L)
            .putLong("lastPcInboxSeq_ep_$nextEpoch", 0L)
        if (!profile?.ip.isNullOrBlank()) {
            ed.putString("lastPcIp", profile!!.ip)
            ProximityService.updateLastPeerIp(profile.ip)
        } else {
            ed.remove("lastPcIp")
            ProximityService.updateLastPeerIp(null)
        }
        ed.commit()
    }

    /** 使用 [id] 对应电脑的 Keystore 密钥计算 HMAC-SHA256；调用方需持有 KeyVault 锁。 */
    private fun hmacFor(ctx: Context, id: ByteArray, msg: ByteArray): ByteArray {
        val store = ks()
        val alias = resolveKeyAlias(ctx, store, id) ?: throw IllegalStateException("Pairing key missing")
        val key = store.getKey(alias, null) ?: throw IllegalStateException("Pairing key missing")
        return Mac.getInstance("HmacSHA256").run { init(key); doFinal(msg) }
    }

    /** 原子性地读取 pcId 并使用 Keystore 密钥生成 v1 应答，防止与 unpair/re-pair 交错。 */
    @Synchronized
    fun respondV1(ctx: Context, challenge: ByteArray, unlocked: Boolean): V1RespondResult =
        respondV1ForPcId(ctx, pcId(ctx), challenge, unlocked)

    /** 优先按来访局域网 IP 匹配已绑定电脑的密钥生成 v1 应答，支持多台电脑同时靠近/远离。 */
    @Synchronized
    fun respondV1ForIp(ctx: Context, remoteIp: String?, challenge: ByteArray, unlocked: Boolean): V1RespondResult {
        val cleanIp = remoteIp?.trim()?.takeIf { it.isNotEmpty() }
        if (cleanIp != null) {
            val matched = listSavedPcs(ctx).firstOrNull { !it.unboundByPc && it.ip == cleanIp }
            if (matched != null && hasKeyForPc(ctx, matched.pcIdB64)) {
                val decoded = runCatching { android.util.Base64.decode(matched.pcIdB64, android.util.Base64.NO_WRAP) }.getOrNull()
                if (decoded != null && decoded.size == 16) {
                    return respondV1ForPcId(ctx, decoded, challenge, unlocked)
                }
            }
        }
        return respondV1ForPcId(ctx, pcId(ctx), challenge, unlocked)
    }

    private fun respondV1ForPcId(ctx: Context, id: ByteArray?, challenge: ByteArray, unlocked: Boolean): V1RespondResult {
        if (challenge.size != BtpProtocol.CHALLENGE_LEN || challenge[0] != BtpProtocol.VERSION) {
            return V1RespondResult.InvalidChallenge
        }
        if (id == null) return V1RespondResult.NotPaired
        return try {
            val resp = BtpProtocol.respond({ m -> hmacFor(ctx, id, m) }, id, challenge, unlocked)
                ?: return V1RespondResult.InvalidChallenge
            V1RespondResult.Success(resp)
        } catch (e: Exception) {
            V1RespondResult.Error(e.javaClass.simpleName)
        }
    }

    /** 原子性地校验请求 pcId（匹配任意已绑定电脑，自动无感切换）与 pcMac 并生成 UDP 发现应答 MAC。 */
    @Synchronized
    fun respondDiscovery(
        ctx: Context,
        reqPcId: ByteArray,
        nonce: ByteArray,
        tsBytes: ByteArray,
        pcMac: ByteArray,
        port: Int,
        remoteIp: String? = null,
    ): ByteArray? {
        if (reqPcId.size != 16 || nonce.size != 16 || tsBytes.size != 8 || pcMac.size != 32 || port !in 1..65535) {
            return null
        }
        val matched = allBoundPcIdsLocked(ctx).firstOrNull { MessageDigest.isEqual(it, reqPcId) } ?: return null
        return try {
            val reqSigned = P2pChallengeServer.buildDiscoveryReqSignedInput(matched, nonce, tsBytes)
            val expectedPcMac = hmacFor(ctx, matched, reqSigned)
            if (expectedPcMac.size != 32 || !MessageDigest.isEqual(expectedPcMac, pcMac)) {
                return null
            }
            val cleanIp = remoteIp?.trim()?.takeIf { it.isNotEmpty() }
            if (cleanIp != null) {
                updateSavedPcIpLocked(ctx, b64(matched), cleanIp)
            }
            autoActivateMatchedPcLocked(ctx, matched)
            val macInput = P2pChallengeServer.buildDiscoveryMacInput(matched, nonce, port)
            val mac = hmacFor(ctx, matched, macInput)
            if (mac.size == 32) mac else null
        } catch (_: Exception) {
            null
        }
    }

    /** 原子性地使用配对 pcId + Keystore HMAC 密钥校验 Step 1 服务端身份 MAC (BTP1-SRV)。 */
    @Synchronized
    fun verifyServerChallenge(ctx: Context, challenge: ByteArray, serverMac: ByteArray): Boolean =
        verifyServerChallengeForPc(ctx, pcId(ctx), challenge, serverMac)

    @Synchronized
    fun verifyServerChallengeForPc(ctx: Context, id: ByteArray?, challenge: ByteArray, serverMac: ByteArray): Boolean {
        if (id == null || challenge.size != BtpProtocol.CHALLENGE_LEN ||
            challenge[0] != BtpProtocol.VERSION ||
            serverMac.size != PcControlClient.MAC_LEN
        ) return false
        return try {
            val expected = hmacFor(ctx, id, PcControlClient.buildServerChallengeMacInput(id, challenge))
            expected.size == PcControlClient.MAC_LEN && MessageDigest.isEqual(expected, serverMac)
        } catch (_: Exception) {
            false
        }
    }

    /** 原子性地使用配对 pcId + Keystore HMAC 密钥为 PC 远程控制命令签名 (BTP1-CMD)。 */
    @Synchronized
    fun signRemoteCommand(ctx: Context, cmd: Byte, challenge: ByteArray): ByteArray? =
        signRemoteCommandForPc(ctx, pcId(ctx), cmd, challenge)

    @Synchronized
    fun signRemoteCommandForPc(ctx: Context, id: ByteArray?, cmd: Byte, challenge: ByteArray): ByteArray? {
        if (id == null || challenge.size != BtpProtocol.CHALLENGE_LEN || challenge[0] != BtpProtocol.VERSION) return null
        return try {
            val macInput = PcControlClient.buildCommandMacInput(cmd, id, challenge)
            val mac = hmacFor(ctx, id, macInput)
            if (mac.size == PcControlClient.MAC_LEN) mac else null
        } catch (_: Exception) {
            null
        }
    }

    /** 原子性地使用配对 pcId + Keystore HMAC 密钥校验 Step 3 服务端响应 MAC (BTP1-SRVR)。 */
    @Synchronized
    fun verifyServerResponse(
        ctx: Context,
        challenge: ByteArray,
        cmd: Byte,
        jsonBytes: ByteArray,
        respMac: ByteArray,
    ): Boolean = verifyServerResponseForPc(ctx, pcId(ctx), challenge, cmd, jsonBytes, respMac)

    @Synchronized
    fun verifyServerResponseForPc(
        ctx: Context,
        id: ByteArray?,
        challenge: ByteArray,
        cmd: Byte,
        jsonBytes: ByteArray,
        respMac: ByteArray,
    ): Boolean {
        if (id == null || challenge.size != BtpProtocol.CHALLENGE_LEN ||
            challenge[0] != BtpProtocol.VERSION ||
            jsonBytes.isEmpty() ||
            jsonBytes.size > PcControlClient.MAX_RESPONSE_BYTES ||
            respMac.size != PcControlClient.MAC_LEN
        ) return false
        return try {
            val expected = hmacFor(ctx, id, PcControlClient.buildServerResponseMacInput(id, challenge, cmd, jsonBytes))
            expected.size == PcControlClient.MAC_LEN && MessageDigest.isEqual(expected, respMac)
        } catch (_: Exception) {
            false
        }
    }

    /** 查询当前配对密钥的硬件安全级别（StrongBox / TEE / 软件）。 */
    @Synchronized
    fun securityLevelLabel(ctx: Context): String {
        if (!isPaired(ctx)) return "未配对"
        return try {
            val id = pcId(ctx) ?: return "未配对"
            val store = ks()
            val alias = resolveKeyAlias(ctx, store, id) ?: return "未配对"
            val key = store.getKey(alias, null) as? SecretKey ?: return "Android Keystore"
            val factory = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox 独立安全芯片"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE 硬件可信执行环境"
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "软件 Keystore"
                    else -> "Android Keystore"
                }
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) "TEE 硬件可信执行环境" else "软件 Keystore"
            }
        } catch (_: Exception) {
            "Android Keystore"
        }
    }

    var Context.requireUnlocked: Boolean
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("requireUnlocked", false)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("requireUnlocked", v).apply() }

    var Context.autoStartOnBoot: Boolean
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("autoStartOnBoot", true)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("autoStartOnBoot", v).apply() }

    /** P2P TCP 挑战服务开关，默认关闭（需用户显式启用）。 */
    var Context.p2pEnabled: Boolean
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("p2pEnabled", false)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("p2pEnabled", v).apply() }

    /** 最近一次经已认证 UDP 发现获取的电脑 IP（不覆盖用户手动指定的 manualPcIp）。 */
    var Context.lastPcIp: String?
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("lastPcIp", null)?.takeIf { it.isNotBlank() }
        set(v) {
            val ed = getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            if (v.isNullOrBlank()) ed.remove("lastPcIp") else ed.putString("lastPcIp", v.trim())
            ed.apply()
        }

    /** 用户在 UI 手动指定的电脑 IP，优先级高于自动发现。 */
    var Context.manualPcIp: String?
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("manualPcIp", null)?.takeIf { it.isNotBlank() }
        set(v) {
            val ed = getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            if (v.isNullOrBlank()) ed.remove("manualPcIp") else ed.putString("manualPcIp", v.trim())
            ed.apply()
        }

    /** 手动指定优先，其次使用本次运行或持久化的发现结果。 */
    fun resolvePcIp(ctx: Context): String? =
        DirectWifi.host(ctx) ?: resolveLanPcIp(ctx)

    /** 仅解析局域网 PC IP（排除当前 Wi-Fi Direct 地址，用于直连失败时回退到局域网）。 */
    fun resolveLanPcIp(ctx: Context): String? {
        val directHost = DirectWifi.host(ctx)
        val candidates = listOf(ctx.manualPcIp, ProximityService.lastPeerIp, ctx.lastPcIp)
        return candidates.firstOrNull { !it.isNullOrBlank() && it != directHost }
    }

    fun activePcDisplayName(ctx: Context): String {
        val id = pcId(ctx)
        if (id != null) {
            val b64 = android.util.Base64.encodeToString(id, android.util.Base64.NO_WRAP)
            val saved = listSavedPcs(ctx).firstOrNull { it.pcIdB64 == b64 && !it.unboundByPc }
            if (saved != null && saved.name.isNotBlank()) return saved.name
        }
        return resolvePcIp(ctx) ?: "电脑"
    }

    /**
     * 记录经双向 HMAC 认证的电脑 IP（来自 BLE IP_SYNC_UUID、P2P 挑战或 UDP 发现），
     * 更新自动发现结果，保留手动设置。
     */
    @Synchronized
    fun recordAuthenticatedPcIp(ctx: Context, ip: String?) {
        val clean = ip?.trim()?.takeIf { BtpProtocol.ipv4ToBytes(it) != null } ?: return
        if (DirectWifi.host(ctx) == clean) return
        val appCtx = ctx.applicationContext
        appCtx.lastPcIp = clean
        ProximityService.updateLastPeerIp(clean)
    }

    /** 校验并解析 BLE PC->Phone IP 同步帧 (BTP1-IP, 59B)，支持匹配任意已绑定电脑并自动切换。 */
    @Synchronized
    fun verifyPcIpSync(ctx: Context, packet: ByteArray): String? {
        if (packet.size != BtpProtocol.IP_SYNC_PC_LEN) return null
        val pktPcId = packet.copyOfRange(7, 23)
        val matched = allBoundPcIdsLocked(ctx).firstOrNull { MessageDigest.isEqual(it, pktPcId) } ?: return null
        val ip = BtpProtocol.verifyAndParsePcIpSync(packet, matched) { msg -> hmacFor(ctx, matched, msg) } ?: return null
        autoActivateMatchedPcLocked(ctx, matched)
        updateSavedPcIpLocked(ctx, b64(matched), ip)
        return ip.takeIf { pcId(ctx)?.contentEquals(matched) == true }
    }

    /** 校验并解析 BLE PC->Phone 锁屏状态同步帧 (BTP1-PCST, 58B)，支持匹配任意已绑定电脑并自动切换。 */
    data class VerifiedPcState(val pcIdB64: String, val state: Byte)

    @Synchronized
    fun verifyPcStateSync(ctx: Context, packet: ByteArray): VerifiedPcState? {
        if (packet.size != BtpProtocol.PC_STATE_LEN) return null
        val pktPcId = packet.copyOfRange(9, 25)
        val matched = allBoundPcIdsLocked(ctx).firstOrNull { MessageDigest.isEqual(it, pktPcId) } ?: return null
        val state = BtpProtocol.verifyAndParsePcState(packet, matched) { msg -> hmacFor(ctx, matched, msg) } ?: return null
        val id = b64(matched)
        clearUnboundFlagLocked(ctx, id)
        return VerifiedPcState(id, state)
    }

    /** 处理电脑发来的 BLE 解绑通知帧：仅当该 pcId 确实在本机已绑定列表中时标记为已被电脑解绑并返回电脑名称。 */
    @Synchronized
    fun handleRemoteUnbindNotice(ctx: Context, revokedPcId: ByteArray, remoteMachineName: String): String? {
        if (revokedPcId.size != 16) return null
        val revokedB64 = b64(revokedPcId)
        val isActive = pcId(ctx)?.let { MessageDigest.isEqual(it, revokedPcId) } == true
        val list = listSavedPcs(ctx).toMutableList()
        val idx = list.indexOfFirst { it.pcIdB64 == revokedB64 }
        if (!isActive && idx < 0) return null
        if (list.getOrNull(idx)?.unboundByPc == true) return null

        val displayName = when {
            idx >= 0 && list[idx].name.isNotBlank() -> list[idx].name
            remoteMachineName.isNotBlank() -> remoteMachineName
            else -> "已绑定电脑"
        }
        if (idx >= 0) {
            val existing = list[idx]
            list[idx] = existing.copy(
                name = if (existing.generatedName && !existing.manuallyNamed && isDefaultPcName(existing.name) && remoteMachineName.isNotBlank()) remoteMachineName else existing.name,
                unboundByPc = true,
            )
            savePcProfilesLocked(ctx, list)
        } else if (isActive) {
            list.add(0, SavedPcProfile(revokedB64.take(8), displayName, revokedB64, resolvePcIp(ctx), unboundByPc = true))
            savePcProfilesLocked(ctx, list)
        }
        if (isActive) {
            val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val nextEpoch = nextPairingEpochLocked(prefs)
            prefs.edit().putLong("pairingEpoch", nextEpoch).commit()
        }
        return displayName
    }

    /** 构造已签名的 BLE Phone->PC IP 同步帧 (BTP1-PHIP, 61B)。 */
    @Synchronized
    fun buildPhoneIpSync(ctx: Context, phoneIpv4: ByteArray): ByteArray? {
        if (phoneIpv4.size != 4) return null
        val id = pcId(ctx) ?: return null
        return try {
            BtpProtocol.buildPhoneIpSyncPacket(id, phoneIpv4) { msg -> hmacFor(ctx, id, msg) }
        } catch (_: Exception) {
            null
        }
    }

    /** 获取手机当前 Wi-Fi (wlan*) 或可用的局域网 IPv4（4 字节网络序）。 */
    fun findLocalWlanIpv4(): ByteArray? {
        return try {
            val ifaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            var fallback: ByteArray? = null
            for (ni in ifaces) {
                if (!ni.isUp || ni.isLoopback || ni.isPointToPoint) continue
                val name = ni.name.lowercase()
                for (addr in ni.inetAddresses) {
                    if (addr !is Inet4Address || addr.isLoopbackAddress || addr.isLinkLocalAddress) continue
                    val raw = addr.address
                    if (BtpProtocol.formatValidLanIpv4(raw) == null) continue
                    if (name.startsWith("wlan")) return raw
                    if (fallback == null) fallback = raw
                }
            }
            fallback
        } catch (_: Exception) {
            null
        }
    }

    @Volatile
    private var lastUdpDiscoverAtMs: Long = 0L
    private val udpDiscoverLock = Any()
    private val discoveryRng = SecureRandom()

    /**
     * 绑定到指定 [snapshot] 的限流 UDP 发现：仅探测 snapshot.pcId，且绝不在中途自动切换到其它电脑。
     */
    fun discoverPcIpThrottledForBinding(
        ctx: Context,
        snapshot: BindingSnapshot,
        port: Int = PcControlClient.DEFAULT_PORT,
        timeoutMs: Int = 1200,
        minIntervalMs: Long = 3000L,
        directNetwork: android.net.Network? = null,
    ): String? {
        if (!isBindingCurrent(ctx, snapshot)) return null
        val now = System.currentTimeMillis()
        synchronized(udpDiscoverLock) {
            if (now - lastUdpDiscoverAtMs < minIntervalMs) return null
            lastUdpDiscoverAtMs = now
        }
        val appCtx = ctx.applicationContext
        val nonce = ByteArray(16).also { discoveryRng.nextBytes(it) }
        val reqBytes = synchronized(this) {
            if (!isBindingCurrent(appCtx, snapshot)) return null
            try {
                BtpProtocol.buildPcDiscoveryRequest(snapshot.pcId, nonce, System.currentTimeMillis()) { msg ->
                    hmacFor(appCtx, snapshot.pcId, msg)
                }
            } catch (_: Exception) {
                null
            }
        } ?: return null

        val targets = LinkedHashSet<InetAddress>()
        try {
            targets.add(InetAddress.getByName("255.255.255.255"))
            val ifaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            for (ni in ifaces) {
                if (!ni.isUp || ni.isLoopback) continue
                for (ia in ni.interfaceAddresses) {
                    val bcast = ia.broadcast
                    if (bcast is Inet4Address) targets.add(bcast)
                }
            }
        } catch (_: Exception) {
        }
        if (directNetwork != null) {
            targets.clear()
            val cm = ctx.getSystemService(android.net.ConnectivityManager::class.java)
            val link = cm.getLinkProperties(directNetwork) ?: return null
            if (android.os.Build.VERSION.SDK_INT >= 30) link.dhcpServerAddress?.let { targets.add(it) }
            link.routes.mapNotNull { it.gateway }.filterIsInstance<Inet4Address>()
                .filterNot { it.isAnyLocalAddress }.forEach { targets.add(it) }
            link.interfaceName?.let { NetworkInterface.getByName(it) }?.interfaceAddresses
                ?.mapNotNull { it.broadcast }?.forEach { targets.add(it) }
            targets.add(InetAddress.getByName("255.255.255.255"))
        }
        if (targets.isEmpty()) return null

        return try {
            DatagramSocket().use { sock ->
                directNetwork?.bindSocket(sock)
                sock.broadcast = true
                val deadline = System.currentTimeMillis() + timeoutMs.coerceAtLeast(200)
                for (target in targets) {
                    try { sock.send(DatagramPacket(reqBytes, reqBytes.size, target, port)) } catch (_: Exception) {}
                }
                val recvBuf = ByteArray(128)
                while (true) {
                    val rem = (deadline - System.currentTimeMillis()).toInt()
                    if (rem <= 0) break
                    sock.soTimeout = rem.coerceAtLeast(50)
                    val dp = DatagramPacket(recvBuf, recvBuf.size)
                    try {
                        sock.receive(dp)
                    } catch (_: java.net.SocketTimeoutException) {
                        break
                    }
                    val pkt = recvBuf.copyOfRange(0, dp.length)
                    val verified = synchronized(this) {
                        if (!isBindingCurrent(appCtx, snapshot)) return null
                        BtpProtocol.verifyPcDiscoveryResponse(pkt, snapshot.pcId, nonce) { msg ->
                            hmacFor(appCtx, snapshot.pcId, msg)
                        } != null
                    }
                    if (verified) {
                        val senderIp = dp.address?.hostAddress
                        if (BtpProtocol.ipv4ToBytes(senderIp) != null && senderIp != null) {
                            synchronized(this) {
                                if (!isBindingCurrent(appCtx, snapshot)) return null
                                if (directNetwork != null || DirectWifi.host(ctx) == senderIp) return senderIp
                                updateSavedPcIpLocked(appCtx, snapshot.pcIdB64, senderIp)
                                if (!snapshot.savedProfileOnly) {
                                    appCtx.lastPcIp = senderIp
                                    ProximityService.updateLastPeerIp(senderIp)
                                }
                            }
                            return senderIp
                        }
                    }
                }
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * 限流版 UDP 发现：在连接失败或缺少 PC IP 时自动触发，避免后台轮询频繁广播。
     */
    fun discoverPcIpThrottled(
        ctx: Context,
        port: Int = PcControlClient.DEFAULT_PORT,
        timeoutMs: Int = 1200,
        minIntervalMs: Long = 3000L,
    ): String? {
        val now = System.currentTimeMillis()
        synchronized(udpDiscoverLock) {
            if (now - lastUdpDiscoverAtMs < minIntervalMs) return null
            lastUdpDiscoverAtMs = now
        }
        return discoverPcIp(ctx, port = port, timeoutMs = timeoutMs)
    }

    /**
     * 发送双向 HMAC 认证的 UDP 广播发现请求 ("BTP1-PCDISC", 83B) 到 255.255.255.255 与 Wi-Fi 子网广播，
     * 验证 PC 返回的 "BTP1-PCHERE" (45B) 后记录并返回电脑最新局域网 IP。
     */
    fun discoverPcIp(
        ctx: Context,
        port: Int = PcControlClient.DEFAULT_PORT,
        timeoutMs: Int = 1200,
    ): String? {
        val appCtx = ctx.applicationContext
        appCtx.manualPcIp?.let { return it }
        val boundIds = synchronized(this) { allBoundPcIdsLocked(appCtx) }
        if (boundIds.isEmpty()) return null

        val candidates = ArrayList<Triple<ByteArray, ByteArray, ByteArray>>(boundIds.size)
        val nowMs = System.currentTimeMillis()
        synchronized(this) {
            for (id in boundIds) {
                val nonce = ByteArray(16).also { discoveryRng.nextBytes(it) }
                try {
                    val reqBytes = BtpProtocol.buildPcDiscoveryRequest(id, nonce, nowMs) { msg ->
                        hmacFor(appCtx, id, msg)
                    }
                    candidates.add(Triple(id, nonce, reqBytes))
                } catch (_: Exception) {}
            }
        }
        if (candidates.isEmpty()) return null

        val targets = LinkedHashSet<InetAddress>()
        try {
            targets.add(InetAddress.getByName("255.255.255.255"))
            val ifaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            for (ni in ifaces) {
                if (!ni.isUp || ni.isLoopback) continue
                for (ia in ni.interfaceAddresses) {
                    val bcast = ia.broadcast
                    if (bcast is Inet4Address) targets.add(bcast)
                }
            }
        } catch (_: Exception) {
        }
        if (targets.isEmpty()) return null

        return try {
            DatagramSocket().use { sock ->
                sock.broadcast = true
                val deadline = System.currentTimeMillis() + timeoutMs.coerceAtLeast(200)
                for (target in targets) {
                    for ((_, _, reqBytes) in candidates) {
                        try {
                            sock.send(DatagramPacket(reqBytes, reqBytes.size, target, port))
                        } catch (_: Exception) {
                        }
                    }
                }
                val recvBuf = ByteArray(128)
                while (true) {
                    val rem = (deadline - System.currentTimeMillis()).toInt()
                    if (rem <= 0) break
                    sock.soTimeout = rem.coerceAtLeast(50)
                    val dp = DatagramPacket(recvBuf, recvBuf.size)
                    try {
                        sock.receive(dp)
                    } catch (_: java.net.SocketTimeoutException) {
                        break
                    }
                    val pkt = recvBuf.copyOfRange(0, dp.length)
                    var matchedId: ByteArray? = null
                    synchronized(this) {
                        for ((id, nonce, _) in candidates) {
                            val respPort = BtpProtocol.verifyPcDiscoveryResponse(pkt, id, nonce) { msg ->
                                hmacFor(appCtx, id, msg)
                            }
                            if (respPort != null) {
                                matchedId = id
                                break
                            }
                        }
                    }
                    if (matchedId != null) {
                        val senderIp = dp.address?.hostAddress
                        if (BtpProtocol.ipv4ToBytes(senderIp) != null && senderIp != null) {
                            synchronized(this) {
                                appCtx.manualPcIp?.let { return it }
                                autoActivateMatchedPcLocked(appCtx, matchedId!!)
                                updateSavedPcIpLocked(appCtx, b64(matchedId!!), senderIp)
                            }
                            recordAuthenticatedPcIp(appCtx, senderIp)
                            return senderIp
                        }
                    }
                }
                null
            }
        } catch (_: Exception) {
            null
        }
    }

    /**
     * 解析所有候选 PC IP（按优先级去重）：用于通知推送等需要在 Wi-Fi IP 变动或旧缓存失效时自动回退的场景。
     * 顺序：手动指定 > 运行时已认证发现 > 持久化已认证发现 > 当前配对 pcId 对应的已保存配置 IP。
     */
    fun resolveCandidatePcIps(ctx: Context): List<String> {
        val out = LinkedHashSet<String>()
        DirectWifi.host(ctx)?.let { out.add(it) }
        ctx.manualPcIp?.trim()?.takeIf { it.isNotEmpty() }?.let { out.add(it) }
        ProximityService.lastPeerIp?.trim()?.takeIf { it.isNotEmpty() }?.let { out.add(it) }
        ctx.lastPcIp?.trim()?.takeIf { it.isNotEmpty() }?.let { out.add(it) }
        val curPcId = pcId(ctx)?.let { android.util.Base64.encodeToString(it, android.util.Base64.NO_WRAP) }
        if (curPcId != null) {
            listSavedPcs(ctx)
                .firstOrNull { it.pcIdB64 == curPcId }
                ?.ip?.trim()?.takeIf { it.isNotEmpty() }
                ?.let { out.add(it) }
        }
        return out.toList()
    }

    /** "light" (默认浅色) | "system" (跟随系统) | "dark" (深色) */
    var Context.themeMode: String
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("themeMode", "light") ?: "light"
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("themeMode", v).apply() }

    /** 低电量自动暂停断联锁屏开关，默认关闭（由用户自主选择开启）。 */
    var Context.lowBatteryGuardEnabled: Boolean
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("lowBatteryGuardEnabled", false)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("lowBatteryGuardEnabled", v).apply() }

    /** 低电量阈值（%），默认 20%，范围 5..50。 */
    var Context.lowBatteryThreshold: Int
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt("lowBatteryThreshold", 20).coerceIn(5, 50)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putInt("lowBatteryThreshold", v.coerceIn(5, 50)).apply() }

    /** 回到前台时自动双向同步剪贴板，默认开启。 */
    var Context.autoClipboardSync: Boolean
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("autoClipboardSync", true)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("autoClipboardSync", v).apply() }

    /** 后台复制时是否弹出透明 1x1 窗口瞬读剪贴板（需开启「后台弹出界面」），默认关闭。 */
    var Context.bgClipboardAutoRelay: Boolean
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("bgClipboardAutoRelay", false)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("bgClipboardAutoRelay", v).apply() }

    /** 手机通知镜像到电脑开关，默认关闭（需开启系统「通知使用权」）。 */
    var Context.notificationMirrorEnabled: Boolean
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("notifMirrorEnabled", false)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("notifMirrorEnabled", v).apply() }

    /** 电脑端物理网卡 MAC 地址（用于局域网 Wake-on-LAN 远程开机）。 */
    var Context.pcMacAddress: String?
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("pcMacAddress", null)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("pcMacAddress", v?.trim()).apply() }

    /** 手机截屏自动推送到电脑剪贴板开关（默认关闭）。 */
    var Context.autoSyncScreenshots: Boolean
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("autoSyncScreenshots", false)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("autoSyncScreenshots", v).apply() }

    /** 来电/通话时自动压低电脑音量开关（默认开启）。 */
    var Context.callDuckingEnabled: Boolean
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("callDuckingEnabled", true)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("callDuckingEnabled", v).apply() }

    var Context.lastPcInboxSeq: Long
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong("lastPcInboxSeq", 0L)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putLong("lastPcInboxSeq", v).apply() }

    /** 新手引导是否已完成。 */
    var Context.onboardingCompleted: Boolean
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("onboardingCompleted", false)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("onboardingCompleted", v).apply() }

    fun isPageGuideSeen(ctx: Context, pageKey: String): Boolean =
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("pageGuide_$pageKey", false)

    fun markPageGuideSeen(ctx: Context, pageKey: String) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("pageGuide_$pageKey", true).apply()
    }

    /** 已 Root 设备是否在 P2P 更新下载完成后自动使用 pm install 静默安装，默认开启。 */
    var Context.rootSilentUpdate: Boolean
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("rootSilentUpdate", true)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean("rootSilentUpdate", v).apply() }

    @Synchronized
    fun verifyInterconnectServerChallenge(
        ctx: Context,
        challenge: ByteArray,
        serverMac: ByteArray,
        expectedBinding: BindingSnapshot? = null,
    ): Boolean {
        if (challenge.size != BtpProtocol.CHALLENGE_LEN ||
            challenge[0] != BtpProtocol.VERSION ||
            serverMac.size != InterconnectClient.MAC_LEN
        ) return false
        if (expectedBinding != null && !isBindingCurrent(ctx, expectedBinding)) return false
        val id = expectedBinding?.pcId ?: pcId(ctx) ?: return false
        return try {
            val expected = hmacFor(ctx, id, InterconnectClient.buildServerChallengeMacInput(id, challenge))
            expected.size == InterconnectClient.MAC_LEN && MessageDigest.isEqual(expected, serverMac)
        } catch (_: Exception) {
            false
        }
    }

    @Synchronized
    fun deriveInterconnectSessionKey(
        ctx: Context,
        challenge: ByteArray,
        expectedBinding: BindingSnapshot? = null,
    ): ByteArray? {
        if (challenge.size != BtpProtocol.CHALLENGE_LEN || challenge[0] != BtpProtocol.VERSION) return null
        if (expectedBinding != null && !isBindingCurrent(ctx, expectedBinding)) return null
        val id = expectedBinding?.pcId ?: pcId(ctx) ?: return null
        return try {
            val key = hmacFor(ctx, id, InterconnectClient.buildSessionKeyInput(id, challenge))
            if (key.size == 32) key else null
        } catch (_: Exception) {
            null
        }
    }

    fun deriveUdpTouchpadKey(
        ctx: Context,
        expectedBinding: BindingSnapshot? = null,
    ): ByteArray? {
        if (expectedBinding != null && !isBindingCurrent(ctx, expectedBinding)) return null
        val id = expectedBinding?.pcId ?: pcId(ctx) ?: return null
        return try {
            val key = hmacFor(ctx, id, InterconnectClient.buildUdpKeyInput(id))
            if (key.size == 32) key else null
        } catch (_: Exception) {
            null
        }
    }

    @Synchronized
    fun signInterconnectRequest(
        ctx: Context,
        challenge: ByteArray,
        op: Byte,
        iv: ByteArray,
        cipherAndTag: ByteArray,
        expectedBinding: BindingSnapshot? = null,
    ): ByteArray? {
        if (challenge.size != BtpProtocol.CHALLENGE_LEN || iv.size != InterconnectClient.IV_LEN) return null
        if (expectedBinding != null && !isBindingCurrent(ctx, expectedBinding)) return null
        val id = expectedBinding?.pcId ?: pcId(ctx) ?: return null
        return try {
            val mac = hmacFor(ctx, id, InterconnectClient.buildRequestMacInput(id, challenge, op, iv, cipherAndTag))
            if (mac.size == InterconnectClient.MAC_LEN) mac else null
        } catch (_: Exception) {
            null
        }
    }

    @Synchronized
    fun verifyInterconnectResponse(
        ctx: Context,
        challenge: ByteArray,
        status: Byte,
        iv: ByteArray,
        cipherAndTag: ByteArray,
        respMac: ByteArray,
        expectedBinding: BindingSnapshot? = null,
    ): Boolean {
        if (challenge.size != BtpProtocol.CHALLENGE_LEN ||
            iv.size != InterconnectClient.IV_LEN ||
            respMac.size != InterconnectClient.MAC_LEN
        ) return false
        if (expectedBinding != null && !isBindingCurrent(ctx, expectedBinding)) return false
        val id = expectedBinding?.pcId ?: pcId(ctx) ?: return false
        return try {
            val expected = hmacFor(ctx, id, InterconnectClient.buildResponseMacInput(id, challenge, status, iv, cipherAndTag))
            expected.size == InterconnectClient.MAC_LEN && MessageDigest.isEqual(expected, respMac)
        } catch (_: Exception) {
            false
        }
    }

    data class SavedPcProfile(
        val id: String,
        val name: String,
        val pcIdB64: String,
        val ip: String?,
        val unboundByPc: Boolean = false,
        val manuallyNamed: Boolean = false,
        val generatedName: Boolean = false,
        val suggestedModel: String? = null,
        val detectedModel: String? = null,
        val rejectedSuggestedModel: String? = null,
    )

    private fun savePcProfilesLocked(ctx: Context, list: List<SavedPcProfile>) {
        val arr = org.json.JSONArray()
        list.forEach { p ->
            arr.put(
                org.json.JSONObject()
                    .put("id", p.id)
                    .put("name", p.name)
                    .put("pcIdB64", p.pcIdB64)
                    .put("ip", p.ip)
                    .put("unboundByPc", p.unboundByPc)
                    .put("manuallyNamed", p.manuallyNamed)
                    .put("generatedName", p.generatedName)
                    .put("suggestedModel", p.suggestedModel)
                    .put("detectedModel", p.detectedModel)
                    .put("rejectedSuggestedModel", p.rejectedSuggestedModel)
            )
        }
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("savedPcsJson", arr.toString()).apply()
    }

    private fun ensurePcProfileSavedLocked(ctx: Context, pcIdB64: String, computerModel: String?) {
        val list = listSavedPcs(ctx).toMutableList()
        val existingIdx = list.indexOfFirst { it.pcIdB64 == pcIdB64 }
        if (existingIdx >= 0) {
            val prev = list.removeAt(existingIdx)
            list.add(0, prev.copy(unboundByPc = false, detectedModel = computerModel ?: prev.detectedModel))
        } else {
            val name = computerModel ?: "电脑 ${list.size + 1}"
            list.add(0, SavedPcProfile(pcIdB64.take(8), name, pcIdB64, null, generatedName = computerModel == null, detectedModel = computerModel))
        }
        savePcProfilesLocked(ctx, list)
    }

    private fun isDefaultPcName(name: String) = name.matches(Regex("""电脑\s*[1-9][0-9]*"""))

    @Synchronized
    fun updateDefaultPcName(ctx: Context, binding: BindingSnapshot, model: String): Boolean {
        val clean = model.trim()
        if (clean.length !in 1..80 || clean.any { it.isISOControl() } || !isBindingCurrent(ctx, binding)) return false
        val list = listSavedPcs(ctx).toMutableList()
        val idx = list.indexOfFirst { it.pcIdB64 == binding.pcIdB64 && !it.unboundByPc }
        if (idx < 0) return false
        val current = list[idx]
        val updated = when {
            current.name == clean -> current.copy(
                generatedName = false,
                suggestedModel = null,
                detectedModel = clean,
            )
            current.generatedName -> current.copy(
                name = clean,
                generatedName = false,
                suggestedModel = null,
                detectedModel = clean,
                rejectedSuggestedModel = null,
            )
            current.rejectedSuggestedModel == clean -> current.copy(
                suggestedModel = null,
                detectedModel = clean,
            )
            else -> current.copy(
                suggestedModel = clean,
                detectedModel = clean,
            )
        }
        if (updated == current) return false
        list[idx] = updated
        savePcProfilesLocked(ctx, list)
        return true
    }

    @Synchronized
    fun rejectSuggestedModel(ctx: Context, pcIdB64: String): Boolean {
        val list = listSavedPcs(ctx).toMutableList()
        val idx = list.indexOfFirst { it.pcIdB64 == pcIdB64 }
        if (idx < 0) return false
        val current = list[idx]
        val rejected = current.suggestedModel ?: current.detectedModel ?: return false
        list[idx] = current.copy(
            suggestedModel = null,
            rejectedSuggestedModel = rejected,
        )
        savePcProfilesLocked(ctx, list)
        return true
    }

    private fun updateSavedPcIpLocked(ctx: Context, pcIdB64: String, ip: String) {
        val list = listSavedPcs(ctx).toMutableList()
        val idx = list.indexOfFirst { it.pcIdB64 == pcIdB64 }
        if (idx >= 0 && (list[idx].ip != ip || list[idx].unboundByPc)) {
            list[idx] = list[idx].copy(ip = ip, unboundByPc = false)
            savePcProfilesLocked(ctx, list)
        }
    }

    private fun clearUnboundFlagLocked(ctx: Context, pcIdB64: String) {
        val list = listSavedPcs(ctx).toMutableList()
        val idx = list.indexOfFirst { it.pcIdB64 == pcIdB64 }
        if (idx >= 0 && list[idx].unboundByPc) {
            list[idx] = list[idx].copy(unboundByPc = false)
            savePcProfilesLocked(ctx, list)
        }
    }

    @Synchronized
    fun listSavedPcs(ctx: Context): List<SavedPcProfile> {
        val raw = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString("savedPcsJson", null) ?: return emptyList()
        return try {
            val arr = org.json.JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                val o = arr.optJSONObject(i) ?: return@mapNotNull null
                SavedPcProfile(
                    id = o.optString("id"),
                    name = o.optString("name"),
                    pcIdB64 = o.optString("pcIdB64"),
                    ip = o.optString("ip").takeIf { it.isNotBlank() && it != "null" },
                    unboundByPc = o.optBoolean("unboundByPc", false),
                    manuallyNamed = o.optBoolean("manuallyNamed", false),
                    generatedName = o.optBoolean("generatedName", false),
                    suggestedModel = o.optString("suggestedModel", "").takeIf { it.isNotBlank() },
                    detectedModel = o.optString("detectedModel", "").takeIf { it.isNotBlank() },
                    rejectedSuggestedModel = o.optString("rejectedSuggestedModel", "").takeIf { it.isNotBlank() },
                )
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    @Synchronized
    fun saveCurrentPcProfile(ctx: Context, name: String): Boolean {
        val id = pcId(ctx) ?: return false
        val pcIdB64 = android.util.Base64.encodeToString(id, android.util.Base64.NO_WRAP)
        val ip = ctx.manualPcIp ?: ProximityService.lastPeerIp ?: ctx.lastPcIp
        val list = listSavedPcs(ctx).toMutableList()
        list.removeAll { it.pcIdB64 == pcIdB64 }
        val cleanName = name.trim().ifEmpty { "电脑 ${list.size + 1}" }
        list.add(0, SavedPcProfile(pcIdB64.take(8), cleanName, pcIdB64, ip, unboundByPc = false, manuallyNamed = name.isNotBlank(), generatedName = name.isBlank()))
        savePcProfilesLocked(ctx, list)
        return true
    }

    @Synchronized
    fun renameSavedPc(ctx: Context, pcIdB64: String, newName: String): Boolean {
        val clean = newName.trim()
        if (clean.isEmpty()) return false
        val list = listSavedPcs(ctx).toMutableList()
        val idx = list.indexOfFirst { it.pcIdB64 == pcIdB64 }
        if (idx < 0) return false
        val cur = list[idx]
        val usedSuggested = cur.suggestedModel == clean || cur.detectedModel == clean
        list[idx] = cur.copy(
            name = clean,
            manuallyNamed = true,
            generatedName = false,
            suggestedModel = if (usedSuggested) null else cur.suggestedModel,
            rejectedSuggestedModel = if (usedSuggested) null else cur.rejectedSuggestedModel,
        )
        savePcProfilesLocked(ctx, list)
        return true
    }

    /** 单独解绑并移除指定电脑（不影响手机已绑定的其它电脑）。 */
    @Synchronized
    fun unbindSavedPc(ctx: Context, pcIdB64: String) {
        val curId = pcId(ctx)
        val isActive = curId != null && b64(curId) == pcIdB64
        if (isActive) {
            unpair(ctx)
            return
        }
        try {
            val rawId = android.util.Base64.decode(pcIdB64, android.util.Base64.NO_WRAP)
            if (rawId.size == 16) {
                val store = ks()
                val perPc = pairingKeyAlias(rawId)
                if (store.containsAlias(perPc)) store.deleteEntry(perPc)
            }
        } catch (_: Exception) {}
        removeSavedPc(ctx, pcIdB64)
    }

    enum class SwitchResult { OK, KEY_MISSING }

    /**
     * 切换到已保存的电脑：仅当该电脑的 HMAC 密钥仍在 Keystore 中时才切换 pcId，
     * 否则返回 [SwitchResult.KEY_MISSING]（旧版本保存的配置或已被取消配对，需要重新扫码）。
     */
    @Synchronized
    fun switchToPcProfile(ctx: Context, profile: SavedPcProfile): SwitchResult {
        if (!hasKeyForPc(ctx, profile.pcIdB64)) return SwitchResult.KEY_MISSING
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val nextEpoch = nextPairingEpochLocked(prefs)
        val ok = prefs.edit()
            .putString("pcId", profile.pcIdB64)
            .putLong("pairingEpoch", nextEpoch)
            .remove("lastPcIp")
            .putLong("lastSeenPcClipSeq", 0L)
            .putLong("lastPcInboxSeq", 0L)
            .putLong("lastPcInboxSeq_ep_$nextEpoch", 0L)
            .apply {
                if (!profile.ip.isNullOrBlank()) putString("manualPcIp", profile.ip) else remove("manualPcIp")
            }
            .commit()
        if (ok) {
            ProximityService.updateLastPeerIp(profile.ip?.takeIf { it.isNotBlank() })
        }
        return if (ok) SwitchResult.OK else SwitchResult.KEY_MISSING
    }

    @Synchronized
    private fun removeSavedPc(ctx: Context, pcIdB64: String) {
        val list = listSavedPcs(ctx)
        if (list.none { it.pcIdB64 == pcIdB64 }) return
        savePcProfilesLocked(ctx, list.filter { it.pcIdB64 != pcIdB64 })
    }

    var Context.lastSeenPcClipboardSeq: Long
        get() = getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong("lastSeenPcClipSeq", 0L)
        set(v) { getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putLong("lastSeenPcClipSeq", v).apply() }

    @Synchronized
    fun verifyClipboardServerChallenge(ctx: Context, challenge: ByteArray, serverMac: ByteArray): Boolean {
        if (challenge.size != BtpProtocol.CHALLENGE_LEN ||
            challenge[0] != BtpProtocol.VERSION ||
            serverMac.size != ClipboardSyncClient.MAC_LEN
        ) return false
        val id = pcId(ctx) ?: return false
        return try {
            val expected = hmacFor(ctx, id, ClipboardSyncClient.buildServerChallengeMacInput(id, challenge))
            expected.size == ClipboardSyncClient.MAC_LEN && MessageDigest.isEqual(expected, serverMac)
        } catch (_: Exception) {
            false
        }
    }

    @Synchronized
    fun deriveClipboardSessionKey(ctx: Context, challenge: ByteArray): ByteArray? {
        if (challenge.size != BtpProtocol.CHALLENGE_LEN || challenge[0] != BtpProtocol.VERSION) return null
        val id = pcId(ctx) ?: return null
        return try {
            val key = hmacFor(ctx, id, ClipboardSyncClient.buildSessionKeyInput(id, challenge))
            if (key.size == 32) key else null
        } catch (_: Exception) {
            null
        }
    }

    @Synchronized
    fun signClipboardRequest(
        ctx: Context,
        challenge: ByteArray,
        op: Byte,
        lastSeenPcSeq: Long,
        iv: ByteArray,
        cipherAndTag: ByteArray,
    ): ByteArray? {
        if (challenge.size != BtpProtocol.CHALLENGE_LEN || iv.size != ClipboardSyncClient.IV_LEN) return null
        val id = pcId(ctx) ?: return null
        return try {
            val mac = hmacFor(ctx, id, ClipboardSyncClient.buildRequestMacInput(id, challenge, op, lastSeenPcSeq, iv, cipherAndTag))
            if (mac.size == ClipboardSyncClient.MAC_LEN) mac else null
        } catch (_: Exception) {
            null
        }
    }

    @Synchronized
    fun verifyClipboardResponse(
        ctx: Context,
        challenge: ByteArray,
        status: Byte,
        pcSeq: Long,
        iv: ByteArray,
        cipherAndTag: ByteArray,
        respMac: ByteArray,
    ): Boolean {
        if (challenge.size != BtpProtocol.CHALLENGE_LEN ||
            iv.size != ClipboardSyncClient.IV_LEN ||
            respMac.size != ClipboardSyncClient.MAC_LEN
        ) return false
        val id = pcId(ctx) ?: return false
        return try {
            val expected = hmacFor(ctx, id, ClipboardSyncClient.buildResponseMacInput(id, challenge, status, pcSeq, iv, cipherAndTag))
            expected.size == ClipboardSyncClient.MAC_LEN && MessageDigest.isEqual(expected, respMac)
        } catch (_: Exception) {
            false
        }
    }
}
