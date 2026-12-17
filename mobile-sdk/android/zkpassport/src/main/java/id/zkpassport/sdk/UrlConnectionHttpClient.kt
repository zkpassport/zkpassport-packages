package id.zkpassport.sdk

import id.zkpassport.sdk.core.HttpClient
import id.zkpassport.sdk.core.HttpException
import id.zkpassport.sdk.core.HttpRequest
import id.zkpassport.sdk.core.HttpResponse
import id.zkpassport.sdk.core.WebSocketConnection
import java.io.DataInputStream
import java.io.EOFException
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketException
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener

/** Sends the HTTP requests of the Rust core, and opens its WebSockets. */
internal object UrlConnectionHttpClient : HttpClient {
    private val webSocketClient by lazy { OkHttpClient() }

    override suspend fun send(request: HttpRequest): HttpResponse = exchange(request) { connection, status, reply ->
        val length = connection.contentLengthLong
        // A growing buffer would need twice the body's size for a moment, and Android closes the client app's
        // screens in the background when the app's memory gets that full.
        val body = reply?.use { stream ->
            if (length >= 0) ByteArray(length.toInt()).also { DataInputStream(stream).readFully(it) } else stream.readBytes()
        }
        HttpResponse(status.toUShort(), body ?: ByteArray(0))
    }

    override suspend fun download(request: HttpRequest, path: String): UShort = exchange(request) { _, status, reply ->
        FileOutputStream(path).use { file -> reply?.use { it.copyTo(file) } }
        status.toUShort()
    }

    /** Sends the request, then hands its status and the response's body to [read]. */
    private suspend fun <Answer> exchange(
        request: HttpRequest,
        read: (connection: HttpURLConnection, status: Int, reply: InputStream?) -> Answer,
    ): Answer = withContext(Dispatchers.IO) {
        try {
            val connection = URL(request.url).openConnection() as HttpURLConnection
            try {
                val timeoutMilliseconds = request.timeoutSeconds.toInt() * 1000
                connection.connectTimeout = timeoutMilliseconds
                connection.readTimeout = timeoutMilliseconds
                request.headers.forEach { (name, value) -> connection.setRequestProperty(name, value) }
                request.body?.let { body ->
                    connection.doOutput = true
                    connection.setFixedLengthStreamingMode(body.size)
                    connection.outputStream.use { it.write(body) }
                }
                val status = connection.responseCode
                read(connection, status, if (status >= 400) connection.errorStream else connection.inputStream)
            } finally {
                connection.disconnect()
            }
        } catch (error: SocketException) {
            throw HttpException.ConnectionLost()
        } catch (error: EOFException) {
            throw HttpException.ConnectionLost()
        } catch (error: IOException) {
            throw HttpException.Failed(error.toString())
        } catch (error: OutOfMemoryError) {
            // Not an Exception: uncaught, it would crash the client's app
            throw HttpException.Failed("the phone has not enough free memory for this download")
        }
    }

    override fun openWebSocket(url: String): WebSocketConnection = OkHttpWebSocket(webSocketClient, url)
}

/** A WebSocket of the Rust core: TACEO's OPRF nodes answer only on one. */
private class OkHttpWebSocket(client: OkHttpClient, url: String) : WebSocketConnection {
    private val messages = Channel<Result<String>>(Channel.UNLIMITED)
    private val socket = client.newWebSocket(Request.Builder().url(url).build(), object : WebSocketListener() {
        override fun onMessage(webSocket: WebSocket, text: String) {
            messages.trySend(Result.success(text))
        }

        // A node that refuses the request closes the WebSocket with a code and a reason
        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            messages.trySend(Result.failure(HttpException.Closed(code.toUShort(), reason)))
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            messages.trySend(Result.failure(HttpException.Failed(t.toString())))
        }
    })

    override suspend fun send(text: String) {
        if (!socket.send(text)) throw HttpException.Failed("the WebSocket is closed")
    }

    // OkHttp has no read timeout on a WebSocket. iOS gives up after 60 s, URLSession's default.
    override suspend fun receive(): String =
        withTimeoutOrNull(60_000) { messages.receive() }?.getOrThrow() ?: throw HttpException.Failed("no answer in 60 s")

    override fun disconnect() {
        socket.close(1000, null)
    }
}
