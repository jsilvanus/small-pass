package fi.italeino.smallpass

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Stores the receiver key pair. The private key is encrypted with an AES-GCM key held in the
 * Android Keystore. That key can only be used within [AUTH_WINDOW_SECONDS] after the user has
 * unlocked with biometrics or the device PIN/pattern/password (see [Lock]).
 *
 * Installs from 0.1.0 kept the private key in plain SharedPreferences. [migrateLegacyKey] encrypts
 * that same key in place after the first unlock, so the key id and public key stay the same.
 */
class KeyStorePrefs(context: Context) {
    private val prefs = context.getSharedPreferences("small_pass_keys", Context.MODE_PRIVATE)

    /** True when an old, unencrypted private key is still stored. */
    fun hasLegacyKey(): Boolean = prefs.getString(LEGACY_PRIVATE, null) != null

    /** Call only after the user has unlocked. Throws [UserNotAuthenticatedException] if too late. */
    fun getOrCreateKeyPair(): SmallPassCrypto.KeyPairB64 {
        migrateLegacyKey()
        val pub = prefs.getString("publicKey", null)
        val id = prefs.getString("keyId", null)
        val enc = prefs.getString(ENC_PRIVATE, null)
        if (pub != null && id != null && enc != null) {
            try {
                return SmallPassCrypto.KeyPairB64(id, pub, decrypt(enc))
            } catch (e: KeyPermanentlyInvalidatedException) {
                // The lock screen was removed or changed in a way that destroys the Keystore key.
                // The old private key cannot be recovered; make a new pair.
                return regenerateKeyPair()
            }
        }
        return regenerateKeyPair()
    }

    fun regenerateKeyPair(): SmallPassCrypto.KeyPairB64 {
        val pair = SmallPassCrypto.generateX25519KeyPair()
        store(pair)
        return pair
    }

    private fun migrateLegacyKey() {
        val legacy = prefs.getString(LEGACY_PRIVATE, null) ?: return
        val pub = prefs.getString("publicKey", null)
        val id = prefs.getString("keyId", null)
        if (pub == null || id == null) {
            prefs.edit().remove(LEGACY_PRIVATE).apply()
            return
        }
        store(SmallPassCrypto.KeyPairB64(id, pub, legacy))
    }

    private fun store(pair: SmallPassCrypto.KeyPairB64) {
        val enc = encrypt(pair.privateKey)
        // commit(): the plain copy must be gone once the encrypted copy is written.
        prefs.edit()
            .putString("keyId", pair.keyId)
            .putString("publicKey", pair.publicKey)
            .putString(ENC_PRIVATE, enc)
            .remove(LEGACY_PRIVATE)
            .commit()
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, wrapKey())
        val ct = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return b64(cipher.iv) + ":" + b64(ct)
    }

    private fun decrypt(stored: String): String {
        val (iv, ct) = stored.split(":").map { Base64.decode(it, Base64.NO_WRAP) }
        val cipher = Cipher.getInstance(TRANSFORM)
        cipher.init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(128, iv))
        return String(cipher.doFinal(ct), Charsets.UTF_8)
    }

    private fun b64(b: ByteArray) = Base64.encodeToString(b, Base64.NO_WRAP)

    private fun wrapKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val builder = KeyGenParameterSpec.Builder(
            ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setUserAuthenticationParameters(
                AUTH_WINDOW_SECONDS,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
            )
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(AUTH_WINDOW_SECONDS)
        }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(builder.build())
        return gen.generateKey()
    }

    companion object {
        const val AUTH_WINDOW_SECONDS = 60
        private const val ALIAS = "small_pass_wrap_v1"
        private const val ENC_PRIVATE = "privateKeyEnc"
        private const val LEGACY_PRIVATE = "privateKey"
        private const val TRANSFORM = "AES/GCM/NoPadding"
    }
}
