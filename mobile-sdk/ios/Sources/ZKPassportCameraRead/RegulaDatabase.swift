import Foundation

// The documents Regula can recognise, 160 MB. Regula's own download runs in a background session, which iOS gives a
// low priority, so the SDK downloads the file itself, as the ZKPassport app does.
@MainActor
enum RegulaDatabase {
    // Every document of every country, with the authenticity checks a phone can run
    static let id = "FullAuthLight"
    // The database generation that Regula's core in Package.swift reads
    private static let generation = "6.1"

    // Hears how much of a running download is done, from 0 to 1
    static var onProgress: (Double) -> Void = { _ in }
    private static var gettingFile: Task<URL, Error>?

    // Callers share one download
    static func file() async throws -> URL {
        if let gettingFile { return try await gettingFile.value }
        let task = Task { try await fileOnDisk() }
        gettingFile = task
        defer { gettingFile = nil }
        return try await task.value
    }

    private static func fileOnDisk() async throws -> URL {
        let file = URL.cachesDirectory.appending(path: "regula-\(id)-\(generation).dat")
        if FileManager.default.fileExists(atPath: file.path) { return file }

        let list = URL(string: "https://software.regulaforensics.com/mobile_sdk_db/\(id)/db.json")!
        let builds = try JSONDecoder().decode(BuildList.self, from: try await URLSession.shared.data(from: list).0)
        guard let newest = builds.versions.last(where: { $0.compatibleCoreVersion == generation }) else {
            throw URLError(.resourceUnavailable)
        }
        let downloaded = try await download(newest.url)
        guard try downloaded.resourceValues(forKeys: [.fileSizeKey]).fileSize == newest.size else {
            throw URLError(.cannotDecodeContentData)
        }
        try FileManager.default.moveItem(at: downloaded, to: file)
        return file
    }

    private static func download(_ url: URL) async throws -> URL {
        let progress = DownloadProgress()
        do {
            return try await URLSession.shared.download(from: url, delegate: progress).0
        } catch let error as URLError where error.code == .networkConnectionLost {
            // iOS cuts the connection while the app is in the background
            guard let received = error.downloadTaskResumeData else { throw error }
            return try await URLSession.shared.download(resumeFrom: received, delegate: progress).0
        }
    }
}

private struct BuildList: Decodable {
    struct Build: Decodable {
        let url: URL
        let compatibleCoreVersion: String
        let size: Int
    }
    let versions: [Build]
}

private final class DownloadProgress: NSObject, URLSessionTaskDelegate {
    private var observation: NSKeyValueObservation?

    func urlSession(_ session: URLSession, didCreateTask task: URLSessionTask) {
        observation = task.progress.observe(\.fractionCompleted) { progress, _ in
            let done = progress.fractionCompleted
            Task { @MainActor in RegulaDatabase.onProgress(done) }
        }
    }
}
