package com.btproximity

import android.app.DownloadManager
import android.content.Intent
import android.net.Uri
import android.provider.DocumentsContract

internal object ClipboardSyncFilter {
    fun shouldPushLocalClipboard(
        text: String?,
        lastAppliedRemote: String?,
        lastPushedLocal: String?,
    ): Boolean {
        if (text.isNullOrEmpty()) return false
        if (BtpProtocol.isPairingSecretText(text)) return false
        if (text.startsWith("btp2pub:", ignoreCase = true)) return false
        if (text == lastAppliedRemote || text == lastPushedLocal) return false
        return true
    }
}

internal object DownloadsNavigator {
    const val EXTERNAL_STORAGE_DOCUMENTS_AUTHORITY = "com.android.externalstorage.documents"
    const val SYNO_DOWNLOADS_DOC_ID = "primary:Download/SynoConnect"
    const val DOCUMENT_DIRECTORY_MIME = "vnd.android.document/directory"

    fun buildSynoDownloadsDocumentUri(): Uri =
        DocumentsContract.buildDocumentUri(EXTERNAL_STORAGE_DOCUMENTS_AUTHORITY, SYNO_DOWNLOADS_DOC_ID)

    fun buildSynoDownloadsTreeUri(): Uri =
        DocumentsContract.buildTreeDocumentUri(EXTERNAL_STORAGE_DOCUMENTS_AUTHORITY, SYNO_DOWNLOADS_DOC_ID)

    fun buildOpenDownloadsIntents(): List<Intent> = listOf(
        Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(buildSynoDownloadsDocumentUri(), DOCUMENT_DIRECTORY_MIME)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        },
        Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(buildSynoDownloadsTreeUri(), DOCUMENT_DIRECTORY_MIME)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        },
        Intent(DownloadManager.ACTION_VIEW_DOWNLOADS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        },
    )
}
