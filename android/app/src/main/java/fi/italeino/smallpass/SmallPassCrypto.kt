package fi.italeino.smallpass

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object SmallPassCrypto {
    const val VERSION = 1
    const val AGENT_ALG = "X25519-HKDF-SHA256-AES256GCM-CHUNKED"
    const val DROP_ALG = "ECDH-P256-HKDF-SHA256-AES256GCM-CHUNKED"
    const val CHUNK_SIZE = 1024 * 1024
    private const val TAG_LEN = 16
    private const val MAX_HEADER = 16 * 1024
    private val KDF_INFO = "small-pass v1 file key".toByteArray(Charsets.UTF_8)

    private val X25519_SPKI_PREFIX = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00
    )
    private val X25519_PKCS8_PREFIX = byteArrayOf(
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20
    )

    private val P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24 = BigInteger.valueOf(121665)
    private val P_MINUS_2 = P.subtract(BigInteger.TWO)
    private val BASEPOINT = ByteArray(32).apply { this[0] = 9 }
    private val rng = SecureRandom()

    data class KeyPairB64(val keyId: String, val publicKey: String, val privateKey: String)
    data class P256Ephemeral(val publicKeyB64: String, val sharedSecret: ByteArray)
    data class DecryptResult(val chunks: Int, val bytes: Long, val name: String?)

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { rng.nextBytes(it) }

    fun b64Encode(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
    fun b64Decode(s: String): ByteArray = Base64.getDecoder().decode(s.trim())

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun keyIdOf(publicKeyB64: String): String = sha256Hex(b64Decode(publicKeyB64)).substring(0, 16)

    fun transferIdOf(token: String): String = sha256Hex(token.toByteArray(Charsets.UTF_8)).substring(0, 12)

    /** Generates an X25519 key pair in base64 SPKI/PKCS8 DER format matching Node crypto. */
    fun generateX25519KeyPair(): KeyPairB64 {
        val privRaw = randomBytes(32)
        val pubRaw = x25519(privRaw, BASEPOINT)
        val pubB64 = b64Encode(X25519_SPKI_PREFIX + pubRaw)
        val privB64 = b64Encode(X25519_PKCS8_PREFIX + privRaw)
        return KeyPairB64(keyIdOf(pubB64), pubB64, privB64)
    }

    fun x25519DiffieHellman(privateKeyPkcs8B64: String, peerPublicKeySpkiB64: String): ByteArray {
        val privDer = b64Decode(privateKeyPkcs8B64)
        require(privDer.size == 48 && privDer.copyOfRange(0, 16).contentEquals(X25519_PKCS8_PREFIX)) {
            "Invalid X25519 PKCS8 private key"
        }
        val pubDer = b64Decode(peerPublicKeySpkiB64)
        require(pubDer.size == 44 && pubDer.copyOfRange(0, 12).contentEquals(X25519_SPKI_PREFIX)) {
            "Invalid X25519 SPKI public key"
        }
        val shared = x25519(privDer.copyOfRange(16, 48), pubDer.copyOfRange(12, 44))
        require(shared.any { it != 0.toByte() }) { "Low-order X25519 public key" }
        return shared
    }

    /** RFC 7748 X25519 scalar multiplication. */
    internal fun x25519(scalar: ByteArray, uBytes: ByteArray): ByteArray {
        require(scalar.size == 32 && uBytes.size == 32)
        val k = scalar.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = (k[31].toInt() and 127).toByte()
        k[31] = (k[31].toInt() or 64).toByte()

        val uCopy = uBytes.copyOf()
        uCopy[31] = (uCopy[31].toInt() and 127).toByte()
        val x1 = decodeLittleEndian(uCopy).mod(P)

        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0

        for (t in 254 downTo 0) {
            val kt = (k[t ushr 3].toInt() ushr (t and 7)) and 1
            swap = swap xor kt
            if (swap != 0) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            swap = kt

            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)

            val daPlusCb = da.add(cb).mod(P)
            val daMinusCb = da.subtract(cb).mod(P)
            x3 = daPlusCb.multiply(daPlusCb).mod(P)
            z3 = x1.multiply(daMinusCb.multiply(daMinusCb).mod(P)).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e)).mod(P)).mod(P)
        }
        if (swap != 0) {
            val tx = x2; x2 = x3; x3 = tx
            val tz = z2; z2 = z3; z3 = tz
        }
        val result = x2.multiply(z2.modPow(P_MINUS_2, P)).mod(P)
        return encodeLittleEndian(result)
    }

    private fun decodeLittleEndian(b: ByteArray): BigInteger {
        val be = ByteArray(b.size)
        for (i in b.indices) be[i] = b[b.size - 1 - i]
        return BigInteger(1, be)
    }

    private fun encodeLittleEndian(v: BigInteger): ByteArray {
        val be = v.toByteArray()
        val out = ByteArray(32)
        var outIdx = 0
        for (i in be.size - 1 downTo 0) {
            if (outIdx < 32) out[outIdx++] = be[i]
        }
        return out
    }

    /** Generates an ephemeral P-256 keypair and derives the ECDH shared secret with the drop server's public key. */
    fun p256EphemeralAgree(serverPublicKeySpkiB64: String): P256Ephemeral {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), rng)
        val eph = kpg.generateKeyPair()
        val serverPub = KeyFactory.getInstance("EC")
            .generatePublic(X509EncodedKeySpec(b64Decode(serverPublicKeySpkiB64)))
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(eph.private)
        ka.doPhase(serverPub, true)
        val shared = ka.generateSecret()
        return P256Ephemeral(b64Encode(eph.public.encoded), shared)
    }

    /** RFC 5869 HKDF-SHA256 producing a 32-byte AES-256 key with info = "small-pass v1 file key". */
    fun deriveKey(sharedSecret: ByteArray, salt: ByteArray): ByteArray {
        val prk = hmacSha256(salt, sharedSecret)
        return hmacSha256(prk, KDF_INFO + byteArrayOf(1))
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    fun nonceFor(baseNonce: ByteArray, index: Long): ByteArray {
        require(baseNonce.size == 12) { "baseNonce must be 12 bytes" }
        val nonce = baseNonce.copyOf()
        val ctr = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(index).array()
        for (i in 0 until 8) {
            nonce[4 + i] = (nonce[4 + i].toInt() xor ctr[i].toInt()).toByte()
        }
        return nonce
    }

    fun aadFor(headerBytes: ByteArray, index: Long, isFinal: Boolean): ByteArray {
        val out = ByteArray(headerBytes.size + 9)
        System.arraycopy(headerBytes, 0, out, 0, headerBytes.size)
        val tail = ByteBuffer.allocate(9).order(ByteOrder.BIG_ENDIAN)
            .putLong(index)
            .put(if (isFinal) 1.toByte() else 0.toByte())
            .array()
        System.arraycopy(tail, 0, out, headerBytes.size, 9)
        return out
    }

    fun aesGcmEncrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(plaintext)
    }

    fun aesGcmDecrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertextWithTag: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertextWithTag)
    }

    /** Decrypts an agent-mode small-pass stream created by src/crypto.mjs. */
    fun decryptAgentStream(
        input: InputStream,
        privateKeyPkcs8B64: String,
        sink: (ByteArray) -> Unit
    ): DecryptResult {
        val hlen = ByteBuffer.wrap(readExact(input, 4)).order(ByteOrder.BIG_ENDIAN).int
        require(hlen in 1..MAX_HEADER) { "Bad header length" }
        val headerBytes = readExact(input, hlen)
        val meta = JSONObject(String(headerBytes, Charsets.UTF_8))
        require(meta.optInt("v", -1) == VERSION && meta.optString("alg") == AGENT_ALG) {
            "Unsupported transfer format"
        }
        val chunkSize = meta.optInt("chunkSize", -1)
        require(chunkSize in 1..CHUNK_SIZE) { "Bad chunk size" }

        val epk = meta.getString("epk")
        val salt = b64Decode(meta.getString("salt"))
        val baseNonce = b64Decode(meta.getString("nonce"))
        require(salt.size == 32) { "Bad salt length" }
        require(baseNonce.size == 12) { "Bad nonce length" }

        val shared = x25519DiffieHellman(privateKeyPkcs8B64, epk)
        val key = deriveKey(shared, salt)
        val name = if (meta.has("name") && !meta.isNull("name")) meta.optString("name") else null

        var index = 0L
        var totalBytes = 0L
        while (true) {
            val fh = readExact(input, 5)
            val flagByte = fh[0].toInt() and 0xFF
            require(flagByte == 0 || flagByte == 1) { "Bad final flag" }
            val isFinal = flagByte == 1
            val bodyLen = ByteBuffer.wrap(fh, 1, 4).order(ByteOrder.BIG_ENDIAN).int
            require(bodyLen >= TAG_LEN && bodyLen <= chunkSize + TAG_LEN) { "Bad frame length" }
            val body = readExact(input, bodyLen)
            val plain = aesGcmDecrypt(key, nonceFor(baseNonce, index), aadFor(headerBytes, index, isFinal), body)
            sink(plain)
            totalBytes += plain.size
            index++
            if (isFinal) {
                require(input.read() == -1) { "Unexpected data after final chunk" }
                return DecryptResult(index.toInt(), totalBytes, name)
            }
        }
    }

    private fun readExact(input: InputStream, n: Int): ByteArray {
        val out = ByteArray(n)
        var offset = 0
        while (offset < n) {
            val r = input.read(out, offset, n - offset)
            if (r < 0) throw EOFException("Input ended early (truncated transfer)")
            offset += r
        }
        return out
    }
}
