package com.btproximity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ClipboardSyncFilterTest {

    @Test
    fun shouldPushLocalClipboardRejectsEmptySecretsAndDuplicates() {
        assertFalse(ClipboardSyncFilter.shouldPushLocalClipboard(null, null, null))
        assertFalse(ClipboardSyncFilter.shouldPushLocalClipboard("", null, null))
        assertFalse(ClipboardSyncFilter.shouldPushLocalClipboard("btp1:secret_payload", null, null))
        assertFalse(ClipboardSyncFilter.shouldPushLocalClipboard("btp2pub:pubkey_payload", null, null))
        assertFalse(ClipboardSyncFilter.shouldPushLocalClipboard("hello", lastAppliedRemote = "hello", lastPushedLocal = null))
        assertFalse(ClipboardSyncFilter.shouldPushLocalClipboard("hello", lastAppliedRemote = null, lastPushedLocal = "hello"))
    }

    @Test
    fun shouldPushLocalClipboardAcceptsFreshTextEvenIfRemoteWasDifferent() {
        assertTrue(ClipboardSyncFilter.shouldPushLocalClipboard("new text", lastAppliedRemote = "old remote", lastPushedLocal = "old local"))
        assertTrue(ClipboardSyncFilter.shouldPushLocalClipboard("new text", lastAppliedRemote = null, lastPushedLocal = null))
    }

    @Test
    fun downloadsNavigatorConstantsMatchExternalStorageDocumentsContract() {
        assertEquals("com.android.externalstorage.documents", DownloadsNavigator.EXTERNAL_STORAGE_DOCUMENTS_AUTHORITY)
        assertEquals("primary:Download/SynoConnect", DownloadsNavigator.SYNO_DOWNLOADS_DOC_ID)
        assertEquals("vnd.android.document/directory", DownloadsNavigator.DOCUMENT_DIRECTORY_MIME)
    }
}
