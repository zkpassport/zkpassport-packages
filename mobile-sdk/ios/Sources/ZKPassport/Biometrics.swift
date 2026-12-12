import LocalAuthentication

/// The App Clip's check that the phone's owner is present before a saved ID is reused: Face ID or Touch ID, else the
/// passcode. A phone with neither set is not blocked.
enum Biometrics {
    static func authenticate(reason: String) async -> Bool {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { return true }
        return await withCheckedContinuation { cont in
            ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, _ in
                cont.resume(returning: ok)
            }
        }
    }
}
