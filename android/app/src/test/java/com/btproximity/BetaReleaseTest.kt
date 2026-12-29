package com.btproximity
import org.junit.Assert.*
import org.junit.Test

class BetaReleaseTest {
    @Test fun ranksNumericAndSuffixBuilds() {
        fun rank(tag: String) = BetaRelease.rank(tag, true, true)!!
        assertTrue(BetaRelease.newer(rank("v0.7.02.10"), rank("0.7.02-beta.9")))
        assertFalse(BetaRelease.newer(rank("v0.7.02-beta"), rank("v0.7.02.2")))
        assertTrue(BetaRelease.newer(BetaRelease.rank("v0.7.02", false, true)!!, rank("0.7.02.5")))
    }
    @Test fun filtersUnexpectedTags() {
        assertNull(BetaRelease.rank("v0.7.02-beta.1", false, false))
        assertNull(BetaRelease.rank("0.7.02.1", true, false))
        assertNull(BetaRelease.rank("bad", false, true))
    }
}
