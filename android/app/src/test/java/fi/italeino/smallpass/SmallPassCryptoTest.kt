package fi.italeino.smallpass

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.json.JSONObject

class SmallPassCryptoTest {
    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    @Test
    fun x25519MatchesRfc7748TestVector() {
        val scalar = hexToBytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        val uCoord = hexToBytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        val expected = hexToBytes("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
        assertArrayEquals(expected, SmallPassCrypto.x25519(scalar, uCoord))
    }

    @Test
    fun x25519KeyAgreementAndAgentStreamRoundTrip() {
        val recv = SmallPassCrypto.generateX25519KeyPair()
        val eph = SmallPassCrypto.generateX25519KeyPair()
        assertEquals(44, SmallPassCrypto.b64Decode(recv.publicKey).size)
        assertTrue(recv.keyId.matches(Regex("^[0-9a-f]{16}$")))

        val sharedSender = SmallPassCrypto.x25519DiffieHellman(eph.privateKey, recv.publicKey)
        val sharedRecv = SmallPassCrypto.x25519DiffieHellman(recv.privateKey, eph.publicKey)
        assertArrayEquals(sharedSender, sharedRecv)

        val salt = SmallPassCrypto.randomBytes(32)
        val baseNonce = SmallPassCrypto.randomBytes(12)
        val key = SmallPassCrypto.deriveKey(sharedSender, salt)
        val headerBytes = JSONObject()
            .put("v", 1)
            .put("alg", SmallPassCrypto.AGENT_ALG)
            .put("epk", eph.publicKey)
            .put("salt", SmallPassCrypto.b64Encode(salt))
            .put("nonce", SmallPassCrypto.b64Encode(baseNonce))
            .put("chunkSize", SmallPassCrypto.CHUNK_SIZE)
            .put("name", "secret.txt")
            .toString()
            .toByteArray(Charsets.UTF_8)

        val plaintext = "hello from small-pass kotlin test!".toByteArray(Charsets.UTF_8)
        val body = SmallPassCrypto.aesGcmEncrypt(
            key,
            SmallPassCrypto.nonceFor(baseNonce, 0),
            SmallPassCrypto.aadFor(headerBytes, 0, true),
            plaintext
        )

        val wire = ByteArrayOutputStream()
        wire.write(ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(headerBytes.size).array())
        wire.write(headerBytes)
        wire.write(byteArrayOf(1))
        wire.write(ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(body.size).array())
        wire.write(body)

        val out = ByteArrayOutputStream()
        val res = SmallPassCrypto.decryptAgentStream(ByteArrayInputStream(wire.toByteArray()), recv.privateKey) {
            out.write(it)
        }
        assertEquals(1, res.chunks)
        assertEquals(plaintext.size.toLong(), res.bytes)
        assertEquals("secret.txt", res.name)
        assertArrayEquals(plaintext, out.toByteArray())
    }
}
