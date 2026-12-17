package id.zkpassport.reactnative

import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.exception.Exceptions
import expo.modules.kotlin.functions.Coroutine
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import expo.modules.kotlin.sharedobjects.SharedRef
import id.zkpassport.sdk.ZKPassport
import id.zkpassport.sdk.core.Request
import id.zkpassport.sdk.core.ZkPassportException
import id.zkpassport.sdk.start
import kotlin.coroutines.cancellation.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class ZKPassportRef(sdk: ZKPassport) : SharedRef<ZKPassport>(sdk)

class RequestRef(request: Request) : SharedRef<Request>(request)

/** Gives JavaScript the Android SDK's `ZKPassport(domain)`, `createRequest` and `request.start`. */
class ZKPassportModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("ZKPassport")

    Class("ZKPassport", ZKPassportRef::class) {
      Constructor { domain: String ->
        ZKPassportRef(ZKPassport(appContext.reactContext ?: throw Exceptions.ReactContextLost(), domain))
      }

      AsyncFunction("createRequest") Coroutine { sdk: ZKPassportRef, requestJson: String ->
        try {
          RequestRef(sdk.ref.createRequest(requestJson))
        } catch (error: ZkPassportException) {
          throw javaScriptError(error)
        }
      }
    }

    Class("Request", RequestRef::class) {
      AsyncFunction("start") Coroutine { request: RequestRef ->
        try {
          val activity = appContext.throwingActivity
          withContext(Dispatchers.Main) { request.ref.start(activity, cameraReader(activity)).json }
        } catch (error: Exception) {
          throw javaScriptError(error)
        }
      }
    }
  }
}

/** The error JavaScript gets. Its `code` names the kind of failure, as `ZkPassportException.code()` does. */
private fun javaScriptError(error: Exception): CodedException = when (error) {
  is CodedException -> error
  is CancellationException -> CodedException("cancelled", "The user closed the check", error)
  is ZkPassportException -> CodedException(error.code(), error.message, error)
  else -> CodedException("failed", error.message, error)
}
