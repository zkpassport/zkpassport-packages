import ExpoModulesCore
import ZKPassport
#if ZKPASSPORT_CAMERA_READ
import ZKPassportCameraRead
#endif

final class ZKPassportRef: SharedRef<ZKPassport> {}
final class RequestRef: SharedRef<Request> {}

/// Gives JavaScript the iOS SDK's `ZKPassport(domain)`, `createRequest` and `request.start`.
public final class ZKPassportModule: Module {
  public func definition() -> ModuleDefinition {
    Name("ZKPassport")

    Class("ZKPassport", ZKPassportRef.self) {
      Constructor { (domain: String) in
        ZKPassportRef(ZKPassport(domain: domain))
      }

      AsyncFunction("createRequest") { (sdk: ZKPassportRef, requestJson: String) async throws -> RequestRef in
        do {
          return RequestRef(try await sdk.ref.createRequest(json: requestJson))
        } catch {
          throw javaScriptError(error)
        }
      }
    }

    Class("Request", RequestRef.self) {
      AsyncFunction("start") { (request: RequestRef) async throws -> String in
        do {
          return try await start(request.ref, appContext: appContext)
        } catch {
          throw javaScriptError(error)
        }
      }
    }
  }
}

/// The proofs as JSON, after the whole check on the SDK's screens.
@MainActor
private func start(_ request: Request, appContext: AppContext?) async throws -> String {
  guard let presenter = appContext?.utilities?.currentViewController() else {
    throw Exception(name: "ZKPassportError", description: "The app has no screen to show the check on", code: "failed")
  }
  return try await request.start(from: presenter, cameraReader: cameraReader()).json
}

/// Regula's reader for IDs without a chip, when the app is built with the config plugin's `regulaLicence`, which
/// bundles the licence file and names it in Info.plist.
private func cameraReader() throws -> CameraIDReader? {
  #if ZKPASSPORT_CAMERA_READ
  guard let licenceName = Bundle.main.object(forInfoDictionaryKey: "ZKPassportRegulaLicence") as? String,
        let licenceUrl = Bundle.main.url(forResource: licenceName, withExtension: nil) else {
    throw Exception(name: "ZKPassportError", description: "The app has no Regula licence", code: "failed")
  }
  return RegulaCameraReader(licence: try Data(contentsOf: licenceUrl))
  #else
  return nil
  #endif
}

/// The error JavaScript gets. Its `code` names the kind of failure, as `ZkPassportError.code()` does.
private func javaScriptError(_ error: Error) -> Exception {
  switch error {
  case let error as Exception:
    return error
  case is CancellationError:
    return Exception(name: "ZKPassportError", description: "The user closed the check", code: "cancelled")
  case let error as ZkPassportError:
    return Exception(name: "ZKPassportError", description: error.localizedDescription, code: error.code())
  default:
    return Exception(name: "ZKPassportError", description: error.localizedDescription, code: "failed")
  }
}
