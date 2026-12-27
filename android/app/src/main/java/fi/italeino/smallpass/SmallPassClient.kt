package fi.italeino.smallpass

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL

object SmallPassClient {
    data class DropResult(val size: Long, val sha256: String)
    data class FetchResult(val transferId: String, val bytes: Long, val chunks: Int, val name: String?)

    fun interface ChunkSource {
        /** Reads up to `length` bytes starting at `offset`. */
        fun readSlice(offset: Long, length: Int): ByteArray
    }

    /**
     * Sends text or a file to a small-pass drop server.
     * If `expectedPublicKey` is provided, verifies GET /info's publicKey matches before sending the PIN.
     */
    fun sendDrop(
        baseUrl: String,
        pin: String,
        expectedPublicKey: String?,
        kind: String,
        name: String,
        size: Long,
        source: ChunkSource,
        onStatus: (String) -> Unit = {},
        onProgress: (Float) -> Unit = {}
    ): DropResult {
        val base = baseUrl.trim().trimEnd('/')
        require(base.startsWith("http://") || base.startsWith("https://")) { "URL must start with http:// or https://" }

        onStatus("Checking drop...")
        val infoResp = httpRequest("GET", "$base/info")
        if (infoResp.code !in 200..299) {
            throw IllegalStateException("Drop unavailable (HTTP ${infoResp.code})")
        }
        val info = JSONObject(String(infoResp.body, Charsets.UTF_8))
        val serverPubKey = info.getString("publicKey")
        val pinned = expectedPublicKey?.trim().orEmpty()
        if (pinned.isNotEmpty() && serverPubKey != pinned) {
            throw SecurityException("Server publicKey does not match pinned publicKey!")
        }
        val verifiedPubKey = pinned.ifEmpty { serverPubKey }
        val chunkSize = info.getInt("chunkSize")
        val maxBytes = info.getLong("maxBytes")
        if (size > maxBytes) {
            throw IllegalArgumentException("Too large for this drop (max $maxBytes bytes)")
        }

        onStatus("Verifying PIN...")
        val pinPayload = JSONObject().put("pin", pin.trim()).toString().toByteArray(Charsets.UTF_8)
        val pinResp = httpRequest("POST", "$base/pin", mapOf("Content-Type" to "application/json"), pinPayload)
        if (pinResp.code !in 200..299) {
            val err = runCatching { JSONObject(String(pinResp.body, Charsets.UTF_8)).optString("error") }.getOrNull()
            throw IllegalStateException(err?.ifBlank { null } ?: "PIN rejected (HTTP ${pinResp.code})")
        }
        val session = JSONObject(String(pinResp.body, Charsets.UTF_8)).getString("session")

        onStatus("Encrypting & starting upload...")
        val eph = SmallPassCrypto.p256EphemeralAgree(verifiedPubKey)
        val salt = SmallPassCrypto.randomBytes(32)
        val baseNonce = SmallPassCrypto.randomBytes(12)
        val key = SmallPassCrypto.deriveKey(eph.sharedSecret, salt)

        val headerJson = JSONObject()
            .put("v", 1)
            .put("alg", SmallPassCrypto.DROP_ALG)
            .put("epk", eph.publicKeyB64)
            .put("salt", SmallPassCrypto.b64Encode(salt))
            .put("nonce", SmallPassCrypto.b64Encode(baseNonce))
            .put("chunkSize", chunkSize)
            .put("kind", kind)
            .put("name", if (kind == "file") name else "")
            .put("size", size)
        val headerBytes = headerJson.toString().toByteArray(Charsets.UTF_8)

        val initResp = httpRequest(
            "POST",
            "$base/init",
            mapOf("Content-Type" to "application/json", "X-Session" to session),
            headerBytes
        )
        if (initResp.code !in 200..299) {
            val err = runCatching { JSONObject(String(initResp.body, Charsets.UTF_8)).optString("error") }.getOrNull()
            throw IllegalStateException(err?.ifBlank { null } ?: "Init failed (HTTP ${initResp.code})")
        }

        val count = maxOf(1L, (size + chunkSize - 1) / chunkSize).toInt()
        var nextIndex = JSONObject(String(initResp.body, Charsets.UTF_8)).getInt("nextIndex")
        var finalResult: DropResult? = null

        while (nextIndex < count) {
            val i = nextIndex
            val offset = i.toLong() * chunkSize
            val len = minOf(chunkSize.toLong(), size - offset).toInt()
            val plain = if (len > 0) source.readSlice(offset, len) else ByteArray(0)
            val isLast = i == count - 1
            val ct = SmallPassCrypto.aesGcmEncrypt(
                key,
                SmallPassCrypto.nonceFor(baseNonce, i.toLong()),
                SmallPassCrypto.aadFor(headerBytes, i.toLong(), isLast),
                plain
            )

            onStatus("Sending part ${i + 1} of $count...")
            val resp = httpRequest(
                "POST",
                "$base/chunk/$i",
                mapOf("Content-Type" to "application/octet-stream", "X-Session" to session),
                ct
            )
            if (resp.code == 409) {
                val stResp = httpRequest("GET", "$base/status", mapOf("X-Session" to session))
                if (stResp.code !in 200..299) throw IllegalStateException("Drop unavailable (HTTP ${stResp.code})")
                nextIndex = JSONObject(String(stResp.body, Charsets.UTF_8)).getInt("nextIndex")
                continue
            }
            if (resp.code !in 200..299) {
                val err = runCatching { JSONObject(String(resp.body, Charsets.UTF_8)).optString("error") }.getOrNull()
                throw IllegalStateException(err?.ifBlank { null } ?: "Part $i failed (HTTP ${resp.code})")
            }
            val body = JSONObject(String(resp.body, Charsets.UTF_8))
            onProgress((i + 1).toFloat() / count.toFloat())
            if (body.optString("status") == "received") {
                finalResult = DropResult(body.getLong("size"), body.getString("sha256"))
                nextIndex = count
            } else {
                nextIndex = body.getInt("nextIndex")
            }
        }
        return finalResult ?: DropResult(size, "")
    }

    /** Fetches and decrypts a one-time agent-mode offer. */
    fun fetchOffer(
        url: String,
        token: String,
        privateKeyPkcs8B64: String,
        out: OutputStream
    ): FetchResult {
        val cleanUrl = url.trim()
        val cleanToken = token.trim()
        require(cleanUrl.startsWith("http://") || cleanUrl.startsWith("https://")) { "URL must start with http:// or https://" }
        require(cleanToken.isNotEmpty()) { "Token is required" }

        val transferId = SmallPassCrypto.transferIdOf(cleanToken)
        val conn = (URL(cleanUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            instanceFollowRedirects = false
            connectTimeout = 15_000
            readTimeout = 60_000
            setRequestProperty("Authorization", "Bearer $cleanToken")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("Sender answered HTTP $code (transfer $transferId)")
            }
            val decrypted = conn.inputStream.use { input ->
                SmallPassCrypto.decryptAgentStream(input, privateKeyPkcs8B64) { chunk ->
                    out.write(chunk)
                }
            }
            out.flush()
            return FetchResult(transferId, decrypted.bytes, decrypted.chunks, decrypted.name)
        } finally {
            conn.disconnect()
        }
    }

    private data class HttpResp(val code: Int, val body: ByteArray)

    private fun httpRequest(
        method: String,
        url: String,
        headers: Map<String, String> = emptyMap(),
        body: ByteArray? = null
    ): HttpResp {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            instanceFollowRedirects = false
            connectTimeout = 15_000
            readTimeout = 60_000
            for ((k, v) in headers) setRequestProperty(k, v)
            if (body != null) {
                doOutput = true
                setFixedLengthStreamingMode(body.size)
            }
        }
        try {
            if (body != null) {
                conn.outputStream.use { it.write(body) }
            }
            val code = conn.responseCode
            val stream: InputStream? = if (code in 200..299) conn.inputStream else conn.errorStream
            val respBytes = stream?.use { readAll(it) } ?: ByteArray(0)
            return HttpResp(code, respBytes)
        } finally {
            conn.disconnect()
        }
    }

    private fun readAll(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        while (true) {
            val r = input.read(buf)
            if (r < 0) break
            out.write(buf, 0, r)
        }
        return out.toByteArray()
    }
}
