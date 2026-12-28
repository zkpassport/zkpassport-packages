package id.zkpassport.reactnative

import android.content.Context
import id.zkpassport.sdk.CameraIdReader
import id.zkpassport.sdk.cameraread.RegulaCameraReader

// The asset the module's build.gradle copies the Regula licence to
private const val REGULA_LICENCE_ASSET = "zkpassport-regula.license"

/** Regula's reader for IDs without a chip: the app is built with the config plugin's `regulaLicence`. */
internal fun cameraReader(context: Context): CameraIdReader? =
  RegulaCameraReader(context.assets.open(REGULA_LICENCE_ASSET).use { it.readBytes() })
