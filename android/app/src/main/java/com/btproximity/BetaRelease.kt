package com.btproximity

internal object BetaRelease {
    private val syntax = Regex("""[vV]?(\d+)\.(\d+)\.(\d+)(?:\.(\d+)|-beta(?:[.-]?(\d+))?)?""", RegexOption.IGNORE_CASE)

    fun rank(tag: String, preview: Boolean, includeBeta: Boolean): List<Int>? {
        val m = syntax.matchEntire(tag.trim()) ?: return null
        val beta = preview || tag.contains("-beta", true)
        if (!includeBeta && beta) return null
        val parts = m.groupValues.drop(1).map { if (it.isEmpty()) 0 else it.toIntOrNull() ?: return null }
        return parts.take(3) + listOf(if (beta) 0 else 1, maxOf(parts[3], parts[4]))
    }

    fun newer(a: List<Int>, b: List<Int>): Boolean {
        for (i in a.indices) if (a[i] != b[i]) return a[i] > b[i]
        return false
    }
}
