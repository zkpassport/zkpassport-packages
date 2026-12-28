package id.zkpassport.sdk

import id.zkpassport.sdk.core.IdData

/** The data read from one ID. */
internal class Document(
    val id: IdData,
    /** The ID's photo as JPEG, for a face match. */
    val faceImage: ByteArray?,
)
