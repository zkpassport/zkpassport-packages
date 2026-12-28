import CoreImage
import CoreML
import CryptoKit
import Foundation
import UIKit
import Vision

// On-device face match via a lazy-downloaded Core ML embedding model. Both DG2 and
// the live capture are embedded here — neither leaves the device. Model is NOT
// bundled (clip size budget). Expected I/O: one image input + one MultiArray output.
//
// Parity with the full app (mobile-sdk/facematch/src/facematch.rs): same SFace
// weights (both store them in 8 bits, in different ways), threshold, AND the
// same 5-point similarity-warp alignment to 112×112 (umeyama + REF_5PTS) so the clip's
// embeddings match the app's and the app's threshold transfers. Landmarks come from
// Vision here (app uses YuNet) — close but not identical point definitions, so a quick
// real-pair sanity check is still worth it.
actor FaceMatcher {
    enum MatchError: LocalizedError {
        case download(String), model(String), noFace, inference(String)
        var errorDescription: String? {
            switch self {
            case .download(let m): return "model download: \(m)"
            case .model(let m): return "model: \(m)"
            case .noFace: return "no face in image"
            case .inference(let m): return "inference: \(m)"
            }
        }
    }

    // SFace as a Core ML .mlpackage (9.3MB), the same package the App Clip downloads.
    // Its 3 files sit side by side in one CDN folder, so they can be sent and uploaded as plain
    // files; the SDK downloads them, rebuilds the package folder, and compiles it.
    static let packageBase = URL(string: "https://cdn.zkpassport.id/models/sface.mlpackage/")!
    // Each file is checked against its SHA-256, because a swapped model could let any face pass.
    static let packageFiles: [(path: String, sha256: String)] = [
        ("Data/com.apple.CoreML/model.mlmodel", "f39d76bf7c243ff9fda7b7a17d1c7788a66fd87e4ec8dd777168945895a1afb1"),
        ("Data/com.apple.CoreML/weights/weight.bin", "de9b900084dc912bf2d008fcb1031a602b511a4255432898fea1f0a9a80a1294"),
        ("Manifest.json", "336613cb1e711580dbb46c826b6a07263c7f692392f4d79583969ad21559136e"),
    ]
    static let threshold = faceMatchThreshold()

    // Reference landmarks at 112×112 that SFace was trained with: L-eye, R-eye, nose, L-mouth, R-mouth.
    private static let ref5: [[Double]] = [
        [38.2946, 51.6963], [73.5318, 51.5014], [56.0252, 71.7366], [41.5493, 92.3655], [70.7299, 92.2041],
    ]

    private var model: MLModel?
    private var inputName = ""
    private var inputSize = 112

    /// Starts the model's download and compiling, which take long the first time, before a face scan needs it.
    static func prepareModel() {
        Task { try? await CompiledModel.shared.url() }
    }

    private func load() async throws -> MLModel {
        if let model { return model }
        let compiled = try await CompiledModel.shared.url()
        let cfg = MLModelConfiguration(); cfg.computeUnits = .all
        guard let m = try? MLModel(contentsOf: compiled, configuration: cfg) else { throw MatchError.model("load") }
        NSLog("[FaceMatcher] model loaded; input=\(m.modelDescription.inputDescriptionsByName.keys.joined(separator: ","))")
        guard let (name, desc) = m.modelDescription.inputDescriptionsByName.first(where: { $0.value.type == .image }) else {
            throw MatchError.model("no image input")
        }
        inputName = name
        if let c = desc.imageConstraint { inputSize = c.pixelsWide }
        model = m; return m
    }

    func embed(_ imageData: Data) async throws -> [Float] {
        guard let cg = UIImage(data: imageData)?.cgImage else { throw MatchError.inference("bad image") }
        let m = try await load()
        NSLog("[FaceMatcher] aligning (\(cg.width)x\(cg.height))")
        guard let aligned = try alignedImage(cg, side: inputSize), let buf = pixelBuffer(aligned, inputSize) else {
            throw MatchError.inference("preprocess")
        }
        NSLog("[FaceMatcher] predicting")
        let input = try MLDictionaryFeatureProvider(dictionary: [inputName: MLFeatureValue(pixelBuffer: buf)])
        guard let out = try? m.prediction(from: input),
              let key = m.modelDescription.outputDescriptionsByName.first(where: { $0.value.type == .multiArray })?.key,
              let arr = out.featureValue(for: key)?.multiArrayValue else { throw MatchError.inference("no embedding") }
        var v = [Float](repeating: 0, count: arr.count)
        for i in 0..<arr.count { v[i] = arr[i].floatValue }
        return l2(v)
    }

    func match(dg2: Data, live: Data) async throws -> (score: Float, passed: Bool) {
        async let a = embed(dg2); async let b = embed(live)
        let s = cosine(try await a, try await b)
        return (s, s >= Self.threshold)
    }

    // 5-point Vision landmarks (top-left px, REF order) → umeyama similarity warp to side×side.
    private func alignedImage(_ cg: CGImage, side: Int) throws -> CGImage? {
        let src = try landmarks5(cg)
        let scale = Double(side) / 112.0
        let dst = Self.ref5.map { [$0[0] * scale, $0[1] * scale] }
        let m = umeyama(src, dst)                                   // [a,b,tx,c,d,ty]: dst = M·[x,y,1]
        let det = m[0] * m[4] - m[1] * m[3]
        guard abs(det) > 1e-9 else { throw MatchError.inference("align") }
        let ia = m[4] / det, ib = -m[1] / det, id = -m[3] / det, ie = m[0] / det
        let ic = -(ia * m[2] + ib * m[5]), iff = -(id * m[2] + ie * m[5])

        guard let (raw, w, h) = rgbaTopLeft(cg) else { throw MatchError.inference("raster") }
        var out = [UInt8](repeating: 0, count: side * side * 4)
        let sample: (Int, Int, Int) -> Double = { x, y, ch in
            (x < 0 || y < 0 || x >= w || y >= h) ? 0 : Double(raw[(y * w + x) * 4 + ch])
        }
        for oy in 0..<side {
            for ox in 0..<side {
                let sx = ia * Double(ox) + ib * Double(oy) + ic
                let sy = id * Double(ox) + ie * Double(oy) + iff
                let x0 = Int(floor(sx)), y0 = Int(floor(sy))
                let dx = sx - Double(x0), dy = sy - Double(y0)
                let o = (oy * side + ox) * 4
                for ch in 0..<3 {
                    let top = sample(x0, y0, ch) * (1 - dx) + sample(x0 + 1, y0, ch) * dx
                    let bot = sample(x0, y0 + 1, ch) * (1 - dx) + sample(x0 + 1, y0 + 1, ch) * dx
                    out[o + ch] = UInt8(max(0, min(255, top * (1 - dy) + bot * dy)))
                }
                out[o + 3] = 255
            }
        }
        guard let provider = CGDataProvider(data: Data(out) as CFData) else { return nil }
        return CGImage(width: side, height: side, bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: side * 4,
                       space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.noneSkipLast.rawValue),
                       provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent)
    }

    private func landmarks5(_ cg: CGImage) throws -> [[Double]] {
        let req = VNDetectFaceLandmarksRequest()
        try? VNImageRequestHandler(cgImage: cg, orientation: .up, options: [:]).perform([req])
        guard let f = req.results?.first, let lm = f.landmarks else { throw MatchError.noFace }
        let w = CGFloat(cg.width), h = CGFloat(cg.height)
        // pointsInImage is bottom-left origin; flip Y to top-left to match rgbaTopLeft + REF_5PTS.
        // (Without the flip the points invert, forcing a umeyama reflection that shrinks the scale.)
        func pts(_ r: VNFaceLandmarkRegion2D?) -> [[Double]]? {
            guard let r else { return nil }
            return r.pointsInImage(imageSize: CGSize(width: w, height: h)).map { [Double($0.x), Double(h - $0.y)] }
        }
        func centroid(_ p: [[Double]]?) -> [Double]? {
            guard let p, !p.isEmpty else { return nil }
            return [p.reduce(0) { $0 + $1[0] } / Double(p.count), p.reduce(0) { $0 + $1[1] } / Double(p.count)]
        }
        guard let le = centroid(pts(lm.leftEye)), let re = centroid(pts(lm.rightEye)),
              let nose = centroid(pts(lm.nose)), let lips = pts(lm.outerLips), !lips.isEmpty else { throw MatchError.noFace }
        let mL = lips.min { $0[0] < $1[0] }!, mR = lips.max { $0[0] < $1[0] }!
        let (eL, eR) = le[0] <= re[0] ? (le, re) : (re, le)   // image-left eye → REF[0]
        return [eL, eR, nose, mL, mR]
    }

    // Umeyama similarity (src→dst), faithful port of the app's umeyama_similarity. Returns [a,b,tx,c,d,ty].
    private func umeyama(_ src: [[Double]], _ dst: [[Double]]) -> [Double] {
        let n = Double(src.count)
        let sm = [src.reduce(0) { $0 + $1[0] } / n, src.reduce(0) { $0 + $1[1] } / n]
        let dm = [dst.reduce(0) { $0 + $1[0] } / n, dst.reduce(0) { $0 + $1[1] } / n]
        var s00 = 0.0, s01 = 0.0, s10 = 0.0, s11 = 0.0, varx = 0.0
        for i in 0..<src.count {
            let scx = src[i][0] - sm[0], scy = src[i][1] - sm[1]
            let dcx = dst[i][0] - dm[0], dcy = dst[i][1] - dm[1]
            s00 += dcx * scx; s01 += dcx * scy; s10 += dcy * scx; s11 += dcy * scy
            varx += scx * scx + scy * scy
        }
        s00 /= n; s01 /= n; s10 /= n; s11 /= n; varx /= n
        let (u, sig, vt) = svd2(s00, s01, s10, s11)
        let d1 = (u.det * vt.det) < 0 ? -1.0 : 1.0
        // R = U · diag(1,d1) · Vt
        let r00 = u.a * vt.a + (u.b * d1) * vt.c
        let r01 = u.a * vt.b + (u.b * d1) * vt.d
        let r10 = u.c * vt.a + (u.d * d1) * vt.c
        let r11 = u.c * vt.b + (u.d * d1) * vt.d
        let s = varx > 1e-12 ? (sig.0 + sig.1 * d1) / varx : 1.0
        let tx = dm[0] - s * (r00 * sm[0] + r01 * sm[1])
        let ty = dm[1] - s * (r10 * sm[0] + r11 * sm[1])
        return [s * r00, s * r01, tx, s * r10, s * r11, ty]
    }

    // 2×2 SVD via eigendecomposition of MᵀM. Returns U, singular values, Vᵀ (each 2×2 as a,b,c,d).
    private func svd2(_ a: Double, _ b: Double, _ c: Double, _ d: Double) -> (u: Mat2, sig: (Double, Double), vt: Mat2) {
        let s11 = a * a + c * c, s12 = a * b + c * d, s22 = b * b + d * d
        let tr = s11 + s22, det = s11 * s22 - s12 * s12
        let tmp = max(0, tr * tr / 4 - det).squareRoot()
        let l1 = tr / 2 + tmp, l2 = max(0, tr / 2 - tmp)
        let sig1 = l1.squareRoot(), sig2 = l2.squareRoot()
        var v1: [Double] = abs(s12) > 1e-12 ? [l1 - s22, s12] : (s11 >= s22 ? [1, 0] : [0, 1])
        let nrm = (v1[0] * v1[0] + v1[1] * v1[1]).squareRoot(); v1 = [v1[0] / nrm, v1[1] / nrm]
        let v2 = [-v1[1], v1[0]]
        func mul(_ v: [Double]) -> [Double] { [a * v[0] + b * v[1], c * v[0] + d * v[1]] }
        let u1 = sig1 > 1e-12 ? mul(v1).map { $0 / sig1 } : [1, 0]
        let u2 = sig2 > 1e-12 ? mul(v2).map { $0 / sig2 } : [-u1[1], u1[0]]
        let u = Mat2(a: u1[0], b: u2[0], c: u1[1], d: u2[1])      // columns u1,u2
        let vt = Mat2(a: v1[0], b: v1[1], c: v2[0], d: v2[1])     // rows v1,v2
        return (u, (sig1, sig2), vt)
    }

    struct Mat2 { let a, b, c, d: Double; var det: Double { a * d - b * c } }

    private func rgbaTopLeft(_ cg: CGImage) -> ([UInt8], Int, Int)? {
        let w = cg.width, h = cg.height
        var buf = [UInt8](repeating: 0, count: w * h * 4)
        guard let ctx = buf.withUnsafeMutableBytes({ p in
            CGContext(data: p.baseAddress, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4,
                      space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)
        }) else { return nil }
        // No context flip: drawing a CGImage into a bitmap context already yields top-left memory
        // rows (row 0 = image top), matching the top-left landmarks + REF_5PTS.
        ctx.draw(cg, in: CGRect(x: 0, y: 0, width: w, height: h))
        return (buf, w, h)
    }

    private func pixelBuffer(_ cg: CGImage, _ side: Int) -> CVPixelBuffer? {
        var pb: CVPixelBuffer?
        CVPixelBufferCreate(kCFAllocatorDefault, side, side, kCVPixelFormatType_32ARGB,
                            [kCVPixelBufferCGImageCompatibilityKey: true, kCVPixelBufferCGBitmapContextCompatibilityKey: true] as CFDictionary, &pb)
        guard let buf = pb else { return nil }
        CVPixelBufferLockBaseAddress(buf, []); defer { CVPixelBufferUnlockBaseAddress(buf, []) }
        guard let ctx = CGContext(data: CVPixelBufferGetBaseAddress(buf), width: side, height: side, bitsPerComponent: 8,
                                  bytesPerRow: CVPixelBufferGetBytesPerRow(buf), space: CGColorSpaceCreateDeviceRGB(),
                                  bitmapInfo: CGImageAlphaInfo.noneSkipFirst.rawValue) else { return nil }
        ctx.draw(cg, in: CGRect(x: 0, y: 0, width: side, height: side))
        return buf
    }

    private func l2(_ v: [Float]) -> [Float] { let n = sqrt(v.reduce(0) { $0 + $1 * $1 }); return n > 0 ? v.map { $0 / n } : v }
    private func cosine(_ a: [Float], _ b: [Float]) -> Float { a.count == b.count ? zip(a, b).reduce(0) { $0 + $1.0 * $1.1 } : 0 }
}

/// The compiled model in the app's caches. When the flow's early start and a face scan ask for it at the same
/// time, it is still downloaded and compiled only once.
private actor CompiledModel {
    static let shared = CompiledModel()
    private var making: Task<URL, Error>?

    func url() async throws -> URL {
        if let making { return try await making.value }
        let task = Task { try await Self.make() }
        making = task
        defer { making = nil }
        return try await task.value
    }

    private static func make() async throws -> URL {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        let compiled = caches.appendingPathComponent("sface.mlmodelc")
        if !FileManager.default.fileExists(atPath: compiled.path) {
            // Older SDK versions kept the previous model under these names
            for old in ["facematch.mlmodelc", "facematch.mlpackage"] {
                try? FileManager.default.removeItem(at: caches.appendingPathComponent(old))
            }
            let pkg = caches.appendingPathComponent("sface.mlpackage")
            let downloaded = FaceMatcher.packageFiles.allSatisfy {
                FileManager.default.fileExists(atPath: pkg.appendingPathComponent($0.path).path)
            }
            if !downloaded {
                for (rel, sha256) in FaceMatcher.packageFiles {
                    let dst = pkg.appendingPathComponent(rel)
                    try FileManager.default.createDirectory(at: dst.deletingLastPathComponent(), withIntermediateDirectories: true)
                    let src = FaceMatcher.packageBase.appendingPathComponent(dst.lastPathComponent)
                    NSLog("[FaceMatcher] downloading \(rel)")
                    let (tmp, resp) = try await URLSession.shared.download(from: src)
                    guard (resp as? HTTPURLResponse)?.statusCode == 200 else {
                        throw FaceMatcher.MatchError.download("\(rel) status \((resp as? HTTPURLResponse)?.statusCode ?? -1)")
                    }
                    let digest = SHA256.hash(data: try Data(contentsOf: tmp)).map { String(format: "%02x", $0) }.joined()
                    guard digest == sha256 else { throw FaceMatcher.MatchError.download("\(rel) hash mismatch") }
                    try? FileManager.default.removeItem(at: dst); try FileManager.default.moveItem(at: tmp, to: dst)
                }
                NSLog("[FaceMatcher] package downloaded")
            }
            NSLog("[FaceMatcher] compiling model")
            let c = try await MLModel.compileModel(at: pkg)
            try? FileManager.default.removeItem(at: compiled); try FileManager.default.moveItem(at: c, to: compiled)
            NSLog("[FaceMatcher] compiled")
        }
        return compiled
    }
}
