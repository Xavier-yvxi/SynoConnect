package com.btproximity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InterconnectStreamTest {

    @Test
    fun streamOpcodesAndConstantsMatchProtocol() {
        assertEquals(10.toByte(), InterconnectClient.OP_SEND_FILE_START)
        assertEquals(11.toByte(), InterconnectClient.OP_SEND_FILE_CHUNK)
        assertEquals(12.toByte(), InterconnectClient.OP_SEND_FILE_FINISH)
        assertEquals(1024 * 1024, InterconnectClient.STREAM_CHUNK_BYTES)
        assertEquals(2L * 1024 * 1024 * 1024, InterconnectClient.MAX_STREAM_FILE_BYTES)
    }

    @Test
    fun buildSendFileStreamJsonFormatsFieldsAndEscapes() {
        val start = InterconnectClient.buildSendFileStartJson(
            fileId = "abc123xyz0",
            fileName = "my \"big\"\\video.mp4",
            fileSize = 3_500_000_000L,
        )
        assertEquals(
            """{"fileId":"abc123xyz0","fileName":"my \"big\"\\video.mp4","fileSize":3500000000}""",
            start
        )

        val chunk = InterconnectClient.buildSendFileChunkJson("abc123xyz0", 1048576L)
        assertEquals("""{"fileId":"abc123xyz0","offset":1048576}""", chunk)

        val finish = InterconnectClient.buildSendFileFinishJson("abc123xyz0", "deadbeef".repeat(8))
        assertEquals("""{"fileId":"abc123xyz0","sha256":"${"deadbeef".repeat(8)}"}""", finish)
    }

    @Test
    fun generateStreamFileIdProduces10LowercaseAlnumChars() {
        val id = InterconnectClient.generateStreamFileId()
        assertEquals(10, id.length)
        assertTrue(id.all { it in 'a'..'z' || it in '0'..'9' })
    }

    @Test
    fun parseDownloadChunkMetaHandlesChunkedAndLegacyResponses() {
        val req = InterconnectClient.buildDownloadFileChunkRequestJson("f1", offset = 2097152L, maxBytes = 1048576)
        assertEquals("""{"fileId":"f1","offset":2097152,"maxBytes":1048576}""", req)

        val nonFinal = InterconnectClient.parseDownloadChunkMeta(
            """{"fileName":"movie.mkv","fileSize":5000000,"offset":1048576,"eof":false}""",
            receivedBytes = 1048576
        )
        assertEquals("movie.mkv", nonFinal.fileName)
        assertEquals(5000000L, nonFinal.fileSize)
        assertEquals(1048576L, nonFinal.offset)
        assertFalse(nonFinal.eof)

        val finalChunk = InterconnectClient.parseDownloadChunkMeta(
            """{"fileName":"movie.mkv","fileSize":5000000,"offset":4194304,"eof":true}""",
            receivedBytes = 805696
        )
        assertTrue(finalChunk.eof)

        val legacySingle = InterconnectClient.parseDownloadChunkMeta(
            """{"fileName":"notes.txt"}""",
            receivedBytes = 128
        )
        assertEquals("notes.txt", legacySingle.fileName)
        assertTrue(legacySingle.eof)
    }
}
