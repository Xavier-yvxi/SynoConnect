package com.btproximity

internal class ChallengeHistory {
    data class Sample(val at: Long, val result: String)
    @Volatile var ble: Sample? = null
        private set
    @Volatile var p2p: Sample? = null
        private set

    fun record(result: String, tcp: Boolean, at: Long = System.currentTimeMillis()) {
        val sample = Sample(at, result)
        if (tcp) p2p = sample else ble = sample
    }

    fun summary(time: (Long) -> String): String {
        fun line(name: String, sample: Sample?) =
            if (sample == null) "$name · 暂无记录" else "$name · ${time(sample.at)} · ${sample.result}"
        return line("BLE", ble) + "\n" + line("P2P", p2p)
    }
}
