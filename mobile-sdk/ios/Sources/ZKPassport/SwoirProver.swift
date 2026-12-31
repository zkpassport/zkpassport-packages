import Foundation
import Swoir
import Swoirenberg

/// Makes the proofs the Rust core asks for, on this phone.
actor SwoirProver: Prover {
    static let shared = SwoirProver()

    private var circuitSizeSetUp: UInt32 = 0
    private var srsPointCount: UInt32 = 0

    func setUp(srsPath: String, circuitSize: UInt32) throws {
        // The prover keeps one setup for the whole app, and every ZKPassport object asks for it
        guard circuitSize > circuitSizeSetUp else { return }
        do {
            srsPointCount = try Swoirenberg.setup_srs(circuit_size: circuitSize, srs_path: srsPath)
            circuitSizeSetUp = circuitSize
        } catch {
            throw ProverError.Failed(reason: "\(error)")
        }
    }

    func prove(circuit: CircuitToProve) throws -> Data {
        let swoirCircuit: Circuit
        let inputs: [String: Any]
        do {
            swoirCircuit = try Circuit(backend: Swoirenberg.self, manifestData: circuit.packagedCircuit,
                                       size: circuit.size)
            swoirCircuit.num_points = srsPointCount
            inputs = try JSONSerialization.jsonObject(with: Data(circuit.inputsJson.utf8)) as? [String: Any] ?? [:]
        } catch {
            throw ProverError.Failed(reason: "\(error)")
        }
        do {
            return try swoirCircuit.prove(inputs, proof_type: "ultra_honk", vkey: circuit.vkey)
        } catch {
            // Inputs that cannot be solved mean the ID fails the circuit's check, not that the prover broke
            let inputsSolveTheCircuit = (try? swoirCircuit.execute(inputs)) != nil
            throw inputsSolveTheCircuit
                ? ProverError.Failed(reason: "\(error)")
                : ProverError.InputsRejected(reason: "\(error)")
        }
    }
}
