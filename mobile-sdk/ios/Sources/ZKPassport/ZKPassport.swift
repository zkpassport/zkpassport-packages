import Foundation
@_exported import ZKPassportMobile

/// Entry point of the ZKPassport SDK. Create one for the client's domain, then build requests with
/// `createRequest`.
public struct ZKPassport {
    private let core: ZkPassport

    /// `domain` is the client's domain, the same as its server uses. Proofs are bound to it.
    public init(domain: String) {
        // A folder of its own: the SDK replaces old files there by name
        let cacheFolder = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("zkpassport")
        core = ZkPassport(domain: domain, http: URLSessionHttpClient.shared, prover: SwoirProver.shared,
                          cacheFolder: cacheFolder.path)
    }

    /// A proof request, built in the app. The client's server checks the proofs against its own copy of the
    /// query and service, so it needs no request from the app. Without a `mode`, the proofs are made in
    /// fast mode.
    public func createRequest(query: Query, service: Service, bind: Bind? = nil, purpose: String? = nil,
                              mode: ProofMode? = nil) throws -> Request {
        try core.createRequest(query: query, service: service, bind: bind, purpose: purpose, mode: mode)
    }

    /// A request for a policy of the client's project in the ZKPassport dashboard. The policy holds the query,
    /// and the app cannot change it. Without a scope in `service` the policy's id is the scope, and without a
    /// `purpose` the policy's purpose is shown.
    public func createRequest(policyId: String, service: Service, bind: Bind? = nil, purpose: String? = nil,
                              mode: ProofMode? = nil) async throws -> Request {
        try await core.createPolicyRequest(policyId: policyId, service: service, bind: bind, purpose: purpose,
                                           mode: mode)
    }

    /// A request from JSON, with the field names of the JavaScript SDK's `createRequest`:
    /// `{ "query": {...}, "service": {...}, "bind": {...}, "purpose": "...", "mode": "fast" }`, or with
    /// `"policyId": "..."` in place of the query.
    public func createRequest(json: String) async throws -> Request {
        try await core.createRequestFromJson(json: json)
    }

    /// Checks that the SDK can reach the ZKPassport registry. Returns the latest circuits root on Ethereum.
    public func latestCircuitsRoot() async throws -> String {
        try await core.latestCircuitsRoot()
    }
}

extension Request {
    /// Makes the proofs on the phone, without the SDK's screens. A request with a face match needs the face
    /// scan from `FaceScanView`; its proof is made on our cloud prover. Send the result to the client's server.
    public func prove(_ document: ZKPassport.Document, faceScan: FaceScan? = nil,
                      onProgress: @escaping @Sendable (ProofProgress) -> Void = { _ in }) async throws -> ProofResult {
        // Cancelling a task does not stop the Rust code it waits for
        try await withTaskCancellationHandler {
            try await prove(id: document.id, faceScan: faceScan, progress: ProgressCallback(report: onProgress))
        } onCancel: {
            cancel()
        }
    }
}

private final class ProgressCallback: ProgressListener {
    let report: @Sendable (ProofProgress) -> Void

    init(report: @escaping @Sendable (ProofProgress) -> Void) {
        self.report = report
    }

    func onProgress(progress: ProofProgress) {
        report(progress)
    }
}
