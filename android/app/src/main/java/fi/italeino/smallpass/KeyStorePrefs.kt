package fi.italeino.smallpass

import android.content.Context

class KeyStorePrefs(context: Context) {
    private val prefs = context.getSharedPreferences("small_pass_keys", Context.MODE_PRIVATE)

    fun getOrCreateKeyPair(): SmallPassCrypto.KeyPairB64 {
        val pub = prefs.getString("publicKey", null)
        val priv = prefs.getString("privateKey", null)
        val id = prefs.getString("keyId", null)
        if (pub != null && priv != null && id != null) {
            return SmallPassCrypto.KeyPairB64(id, pub, priv)
        }
        return regenerateKeyPair()
    }

    fun regenerateKeyPair(): SmallPassCrypto.KeyPairB64 {
        val pair = SmallPassCrypto.generateX25519KeyPair()
        prefs.edit()
            .putString("keyId", pair.keyId)
            .putString("publicKey", pair.publicKey)
            .putString("privateKey", pair.privateKey)
            .apply()
        return pair
    }
}
