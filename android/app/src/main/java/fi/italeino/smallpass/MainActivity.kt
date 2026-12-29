package fi.italeino.smallpass

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.button.MaterialButton
import com.google.android.material.tabs.TabLayout
import com.google.android.material.textfield.TextInputEditText
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private lateinit var keyPrefs: KeyStorePrefs
    private lateinit var currentKeyPair: SmallPassCrypto.KeyPairB64

    private var pickedUri: Uri? = null
    private var pickedName: String = ""
    private var pickedSize: Long = -1L

    private var receivedFile: File? = null
    private var receivedSuggestedName: String = "received.bin"

    private val openDocLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) onFilePicked(uri)
    }

    private val saveDocLauncher = registerForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        val src = receivedFile
        if (uri != null && src != null && src.exists()) {
            ioExecutor.execute {
                try {
                    contentResolver.openOutputStream(uri)?.use { out ->
                        FileInputStream(src).use { input -> input.copyTo(out) }
                    }
                    runOnUiThread { Toast.makeText(this, "Saved file", Toast.LENGTH_SHORT).show() }
                } catch (e: Exception) {
                    runOnUiThread { Toast.makeText(this, "Save failed: ${e.message}", Toast.LENGTH_LONG).show() }
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            android.view.WindowManager.LayoutParams.FLAG_SECURE,
            android.view.WindowManager.LayoutParams.FLAG_SECURE
        )
        keyPrefs = KeyStorePrefs(this)
        if (!Lock.available(this)) {
            Toast.makeText(this, "Set a screen lock (PIN, pattern or fingerprint) first", Toast.LENGTH_LONG).show()
            finish()
            return
        }
        unlock()
    }

    private fun unlock() {
        Lock.prompt(this, onOk = {
            try {
                currentKeyPair = keyPrefs.getOrCreateKeyPair()
                initUi()
            } catch (e: Exception) {
                Toast.makeText(this, "Unlock failed: ${e.message}", Toast.LENGTH_LONG).show()
                finish()
            }
        }, onFail = { finish() })
    }

    private fun initUi() {
        setContentView(R.layout.activity_main)

        val sendPanel = findViewById<LinearLayout>(R.id.sendPanel)
        val receivePanel = findViewById<LinearLayout>(R.id.receivePanel)
        val tabs = findViewById<TabLayout>(R.id.tabs)
        tabs.addOnTabSelectedListener(object : TabLayout.OnTabSelectedListener {
            override fun onTabSelected(tab: TabLayout.Tab) {
                val isSend = tab.position == 0
                sendPanel.visibility = if (isSend) View.VISIBLE else View.GONE
                receivePanel.visibility = if (isSend) View.GONE else View.VISIBLE
            }
            override fun onTabUnselected(tab: TabLayout.Tab) {}
            override fun onTabReselected(tab: TabLayout.Tab) {}
        })

        setupSendTab()
        setupReceiveTab()
    }

    private fun setupSendTab() {
        val etUrl = findViewById<TextInputEditText>(R.id.etDropUrl)
        val etPubKey = findViewById<TextInputEditText>(R.id.etDropPubKey)
        val etPin = findViewById<TextInputEditText>(R.id.etDropPin)
        val etText = findViewById<TextInputEditText>(R.id.etDropText)
        val btnPick = findViewById<MaterialButton>(R.id.btnPickFile)
        val btnClear = findViewById<MaterialButton>(R.id.btnClearFile)
        val btnSend = findViewById<MaterialButton>(R.id.btnSendDrop)
        val pb = findViewById<ProgressBar>(R.id.pbDrop)
        val tvStatus = findViewById<TextView>(R.id.tvDropStatus)

        findViewById<MaterialButton>(R.id.btnPasteDropJson).setOnClickListener {
            val clip = readClipboard()
            if (clip.isNullOrBlank()) {
                Toast.makeText(this, "Clipboard is empty", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            try {
                val obj = JSONObject(clip.trim())
                if (obj.has("url")) etUrl.setText(obj.getString("url"))
                if (obj.has("publicKey")) etPubKey.setText(obj.getString("publicKey"))
                Toast.makeText(this, "Filled from handoff JSON", Toast.LENGTH_SHORT).show()
            } catch (_: Exception) {
                etUrl.setText(clip.trim())
            }
        }

        btnPick.setOnClickListener { openDocLauncher.launch(arrayOf("*/*")) }
        btnClear.setOnClickListener { clearPickedFile() }

        btnSend.setOnClickListener {
            val url = etUrl.text?.toString()?.trim().orEmpty()
            val pubKey = etPubKey.text?.toString()?.trim().orEmpty()
            val pin = etPin.text?.toString()?.trim().orEmpty()
            val text = etText.text?.toString().orEmpty()
            val uri = pickedUri

            if (url.isEmpty() || pin.isEmpty()) {
                tvStatus.text = "Enter Drop URL and PIN."
                return@setOnClickListener
            }
            if (uri == null && text.isEmpty()) {
                tvStatus.text = "Type text or pick a file first."
                return@setOnClickListener
            }

            btnSend.isEnabled = false
            pb.visibility = View.VISIBLE
            pb.progress = 0
            tvStatus.text = "Starting..."

            ioExecutor.execute {
                var tempFile: File? = null
                try {
                    val kind: String
                    val name: String
                    val size: Long
                    val source: SmallPassClient.ChunkSource

                    if (uri != null) {
                        kind = "file"
                        name = pickedName.ifBlank { "upload.bin" }
                        // Copy content URI to app cache file for reliable random-access chunk slicing
                        val cacheCopy = File(cacheDir, "drop-upload.tmp")
                        tempFile = cacheCopy
                        contentResolver.openInputStream(uri)?.use { input ->
                            FileOutputStream(cacheCopy).use { out -> input.copyTo(out) }
                        } ?: throw IllegalStateException("Cannot read selected file")
                        size = cacheCopy.length()
                        source = SmallPassClient.ChunkSource { offset, len ->
                            java.io.RandomAccessFile(cacheCopy, "r").use { raf ->
                                raf.seek(offset)
                                val buf = ByteArray(len)
                                raf.readFully(buf)
                                buf
                            }
                        }
                    } else {
                        kind = "text"
                        name = ""
                        val bytes = text.toByteArray(Charsets.UTF_8)
                        size = bytes.size.toLong()
                        source = SmallPassClient.ChunkSource { offset, len ->
                            bytes.copyOfRange(offset.toInt(), offset.toInt() + len)
                        }
                    }

                    val res = SmallPassClient.sendDrop(
                        baseUrl = url,
                        pin = pin,
                        expectedPublicKey = pubKey.ifBlank { null },
                        kind = kind,
                        name = name,
                        size = size,
                        source = source,
                        onStatus = { msg -> runOnUiThread { tvStatus.text = msg } },
                        onProgress = { frac -> runOnUiThread { pb.progress = (frac * 100).toInt() } }
                    )
                    runOnUiThread {
                        etPin.setText("")
                        pb.progress = 100
                        tvStatus.text = "Received! (${res.size} bytes)\nSHA-256: ${res.sha256.take(16)}..."
                        btnSend.isEnabled = true
                    }
                } catch (e: Exception) {
                    runOnUiThread {
                        tvStatus.text = "Error: ${e.message}"
                        btnSend.isEnabled = true
                    }
                } finally {
                    tempFile?.delete()
                }
            }
        }
    }

    private fun setupReceiveTab() {
        val tvKeyId = findViewById<TextView>(R.id.tvKeyId)
        val tvPubKey = findViewById<TextView>(R.id.tvPublicKey)
        val etUrl = findViewById<TextInputEditText>(R.id.etFetchUrl)
        val etToken = findViewById<TextInputEditText>(R.id.etFetchToken)
        val btnFetch = findViewById<MaterialButton>(R.id.btnFetch)
        val tvStatus = findViewById<TextView>(R.id.tvFetchStatus)
        val etReceivedText = findViewById<EditText>(R.id.etReceivedText)
        etReceivedText.keyListener = null
        val receivedActions = findViewById<LinearLayout>(R.id.receivedActions)
        val btnCopyReceived = findViewById<MaterialButton>(R.id.btnCopyReceived)
        val btnSaveReceived = findViewById<MaterialButton>(R.id.btnSaveReceived)

        fun renderKey() {
            tvKeyId.text = "Your Receiver Key (${currentKeyPair.keyId})"
            tvPubKey.text = currentKeyPair.publicKey
        }
        renderKey()

        findViewById<MaterialButton>(R.id.btnCopyPubKey).setOnClickListener {
            copyToClipboard("small-pass publicKey", currentKeyPair.publicKey)
            Toast.makeText(this, "Public key copied", Toast.LENGTH_SHORT).show()
        }

        findViewById<MaterialButton>(R.id.btnRegenKey).setOnClickListener {
            Lock.prompt(this, onOk = {
                try {
                    currentKeyPair = keyPrefs.regenerateKeyPair()
                    renderKey()
                    Toast.makeText(this, "Generated new key (${currentKeyPair.keyId})", Toast.LENGTH_SHORT).show()
                } catch (e: Exception) {
                    Toast.makeText(this, "Could not make key: ${e.message}", Toast.LENGTH_LONG).show()
                }
            }, onFail = { })
        }

        findViewById<MaterialButton>(R.id.btnPasteOfferJson).setOnClickListener {
            val clip = readClipboard()
            if (clip.isNullOrBlank()) {
                Toast.makeText(this, "Clipboard is empty", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            try {
                val obj = JSONObject(clip.trim())
                if (obj.has("url")) etUrl.setText(obj.getString("url"))
                if (obj.has("token")) etToken.setText(obj.getString("token"))
                Toast.makeText(this, "Filled from offer JSON", Toast.LENGTH_SHORT).show()
            } catch (_: Exception) {
                etUrl.setText(clip.trim())
            }
        }

        btnCopyReceived.setOnClickListener {
            val text = etReceivedText.text?.toString().orEmpty()
            copyToClipboard("small-pass secret", text)
            Toast.makeText(this, "Copied to clipboard", Toast.LENGTH_SHORT).show()
        }

        btnSaveReceived.setOnClickListener {
            saveDocLauncher.launch(receivedSuggestedName)
        }

        btnFetch.setOnClickListener {
            val url = etUrl.text?.toString()?.trim().orEmpty()
            val token = etToken.text?.toString()?.trim().orEmpty()
            if (url.isEmpty() || token.isEmpty()) {
                tvStatus.text = "Enter Offer URL and Token."
                return@setOnClickListener
            }

            btnFetch.isEnabled = false
            tvStatus.text = "Fetching & decrypting..."
            etReceivedText.visibility = View.GONE
            receivedActions.visibility = View.GONE

            ioExecutor.execute {
                val outFile = File(cacheDir, "received-transfer.bin")
                val tmpFile = File(cacheDir, "received-transfer.part")
                try {
                    val res = FileOutputStream(tmpFile).use { fos ->
                        SmallPassClient.fetchOffer(url, token, currentKeyPair.privateKey, fos)
                    }
                    if (outFile.exists()) outFile.delete()
                    tmpFile.renameTo(outFile)
                    receivedFile = outFile
                    receivedSuggestedName = res.name?.ifBlank { null } ?: "received-${res.transferId}.bin"

                    val previewText = if (res.bytes <= 256 * 1024) {
                        val bytes = outFile.readBytes()
                        if (looksLikeUtf8Text(bytes)) String(bytes, Charsets.UTF_8) else null
                    } else null

                    runOnUiThread {
                        etToken.setText("")
                        tvStatus.text = "Decrypted ${res.bytes} bytes (${res.chunks} chunk${if (res.chunks == 1) "" else "s"}, transfer ${res.transferId})."
                        if (previewText != null) {
                            etReceivedText.setText(previewText)
                            etReceivedText.visibility = View.VISIBLE
                            btnCopyReceived.visibility = View.VISIBLE
                        } else {
                            etReceivedText.setText("")
                            etReceivedText.visibility = View.GONE
                            btnCopyReceived.visibility = View.GONE
                        }
                        receivedActions.visibility = View.VISIBLE
                        btnFetch.isEnabled = true
                    }
                } catch (e: Exception) {
                    tmpFile.delete()
                    runOnUiThread {
                        tvStatus.text = "Error: ${e.message}"
                        btnFetch.isEnabled = true
                    }
                }
            }
        }
    }

    private fun onFilePicked(uri: Uri) {
        pickedUri = uri
        var name = "file.bin"
        var size = -1L
        contentResolver.query(uri, null, null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val nameIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = c.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0) name = c.getString(nameIdx) ?: name
                if (sizeIdx >= 0 && !c.isNull(sizeIdx)) size = c.getLong(sizeIdx)
            }
        }
        pickedName = name
        pickedSize = size
        findViewById<TextView>(R.id.tvPickedFile).apply {
            text = if (size >= 0) "Selected: $name ($size bytes)" else "Selected: $name"
            visibility = View.VISIBLE
        }
        findViewById<View>(R.id.btnClearFile).visibility = View.VISIBLE
    }

    private fun clearPickedFile() {
        pickedUri = null
        pickedName = ""
        pickedSize = -1L
        findViewById<TextView>(R.id.tvPickedFile).visibility = View.GONE
        findViewById<View>(R.id.btnClearFile).visibility = View.GONE
    }

    private fun looksLikeUtf8Text(bytes: ByteArray): Boolean {
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            if (v == 0) return false
        }
        return true
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
    }

    private fun readClipboard(): String? {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        return cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()
    }

    override fun onDestroy() {
        super.onDestroy()
        receivedFile?.delete()
        ioExecutor.shutdownNow()
    }
}
