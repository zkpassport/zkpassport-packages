import Foundation

/// Sends the HTTP requests of the Rust core, and opens its WebSockets.
final class URLSessionHttpClient: HttpClient {
    static let shared = URLSessionHttpClient()

    func send(request: HttpRequest) async throws -> HttpResponse {
        let urlRequest = try Self.urlRequest(request)
        // An upload gets a session of its own, so it starts on a new connection
        let session = request.body == nil ? URLSession.shared : URLSession(configuration: .ephemeral)
        defer { if session !== URLSession.shared { session.finishTasksAndInvalidate() } }
        do {
            let (body, response) = try await session.data(for: urlRequest)
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            return HttpResponse(status: UInt16(status), body: body)
        } catch {
            throw Self.httpError(error)
        }
    }

    func download(request: HttpRequest, path: String) async throws -> UInt16 {
        let urlRequest = try Self.urlRequest(request)
        do {
            let (downloadedFile, response) = try await URLSession.shared.download(for: urlRequest)
            let destination = URL(fileURLWithPath: path)
            try? FileManager.default.removeItem(at: destination)
            try FileManager.default.moveItem(at: downloadedFile, to: destination)
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            return UInt16(status)
        } catch {
            throw Self.httpError(error)
        }
    }

    func openWebSocket(url: String) -> WebSocketConnection {
        URLSessionWebSocket(url: URL(string: url)!)
    }

    private static func urlRequest(_ request: HttpRequest) throws -> URLRequest {
        guard let url = URL(string: request.url) else {
            throw HttpError.Failed(reason: "not a valid URL")
        }
        var urlRequest = URLRequest(url: url, timeoutInterval: TimeInterval(request.timeoutSeconds))
        urlRequest.httpMethod = request.body == nil ? "GET" : "POST"
        urlRequest.httpBody = request.body
        for (name, value) in request.headers {
            urlRequest.setValue(value, forHTTPHeaderField: name)
        }
        return urlRequest
    }

    private static func httpError(_ error: Error) -> HttpError {
        if let error = error as? URLError, error.code == .networkConnectionLost {
            return HttpError.ConnectionLost
        }
        return HttpError.Failed(reason: error.localizedDescription)
    }
}

/// A WebSocket of the Rust core: TACEO's OPRF nodes answer only on one.
final class URLSessionWebSocket: WebSocketConnection {
    private let task: URLSessionWebSocketTask

    init(url: URL) {
        task = URLSession.shared.webSocketTask(with: url)
        task.resume()
    }

    func send(text: String) async throws {
        do {
            try await task.send(.string(text))
        } catch {
            throw failure(error)
        }
    }

    func receive() async throws -> String {
        let message: URLSessionWebSocketTask.Message
        do {
            message = try await task.receive()
        } catch {
            throw failure(error)
        }
        guard case .string(let text) = message else {
            throw HttpError.Failed(reason: "the server sent binary data")
        }
        return text
    }

    func disconnect() {
        task.cancel(with: .normalClosure, reason: nil)
    }

    /// A node that refuses the request closes the WebSocket with a code and a reason.
    private func failure(_ error: Error) -> HttpError {
        guard task.closeCode != .invalid else { return HttpError.Failed(reason: error.localizedDescription) }
        let reason = task.closeReason.flatMap { String(data: $0, encoding: .utf8) } ?? ""
        return HttpError.Closed(code: UInt16(task.closeCode.rawValue), reason: reason)
    }
}
