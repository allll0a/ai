package dev.rea.independent

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { MaterialTheme { Surface(Modifier.fillMaxSize()) { ReaHome() } } }
    }
}

@Composable
private fun ReaHome() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var report by remember { mutableStateOf<ApkReport?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            busy = true
            error = null
            report = null
            scope.launch {
                try {
                    report = withContext(Dispatchers.IO) {
                        val file = File.createTempFile("rea-analysis-", ".apk", context.cacheDir)
                        try {
                            context.contentResolver.openInputStream(uri).use { input ->
                                requireNotNull(input) { "Unable to open the selected file." }.use { source ->
                                    file.outputStream().use { target -> source.copyTo(target) }
                                }
                            }
                            ApkAnalyzer(context).analyze(file)
                        } finally { file.delete() }
                    }
                } catch (t: Exception) {
                    error = t.message ?: "APK analysis failed."
                } finally { busy = false }
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Text("REA Independent", style = MaterialTheme.typography.headlineMedium)
            Text("Local-first Android reverse engineering", style = MaterialTheme.typography.bodyMedium)
        }
        item {
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("APK inspection", style = MaterialTheme.typography.titleLarge)
                    Text("Inspect package metadata, DEX files, native libraries and ABIs, resources, permissions, signing certificates and SHA-256 locally.")
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Button(onClick = { picker.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream")) }, enabled = !busy) {
                            Text("Choose APK")
                        }
                        if (busy) CircularProgressIndicator()
                    }
                    error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            }
        }
        report?.let { data ->
            item { Text("Analysis report", style = MaterialTheme.typography.titleLarge) }
            item { ReportRow("File", data.fileName) }
            item { ReportRow("Size", formatBytes(data.fileSizeBytes)) }
            item { ReportRow("Package", data.packageName) }
            item { ReportRow("Version", data.versionName + " (" + data.versionCode + ")") }
            item { ReportRow("Minimum SDK", data.minSdk?.toString() ?: "Unknown") }
            item { ReportRow("Target SDK", data.targetSdk?.toString() ?: "Unknown") }
            item { ReportRow("DEX files", data.dexFiles.joinToString().ifBlank { "None found" }) }
            item { ReportRow("Native libraries", data.nativeLibraries.size.toString()) }
            item { ReportRow("Native ABIs", data.nativeAbis.joinToString().ifBlank { "None found" }) }
            item { ReportRow("Resource files", data.resourceFileCount.toString()) }
            item { ReportRow("APK SHA-256", data.sha256) }
            item { Text("Signing certificate SHA-256 (" + data.signingCertificateSha256.size + ")", style = MaterialTheme.typography.titleMedium) }
            if (data.signingCertificateSha256.isEmpty()) item { Text("No signing certificate metadata returned by Android.") }
            items(data.signingCertificateSha256) { fingerprint -> Text(fingerprint, style = MaterialTheme.typography.bodySmall) }
            item { Text("Native libraries", style = MaterialTheme.typography.titleMedium) }
            if (data.nativeLibraries.isEmpty()) item { Text("No native .so libraries found.") }
            items(data.nativeLibraries) { name -> Text("• " + name, style = MaterialTheme.typography.bodySmall) }
            item { Text("Requested permissions (" + data.requestedPermissions.size + ")", style = MaterialTheme.typography.titleMedium) }
            if (data.requestedPermissions.isEmpty()) item { Text("No requested permissions were declared.") }
            items(data.requestedPermissions) { permission -> Text("• " + permission, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val units = listOf("KB", "MB", "GB")
    var value = bytes.toDouble()
    var unit = "B"
    for (next in units) {
        value /= 1024.0
        unit = next
        if (value < 1024.0 || next == "GB") break
    }
    return String.format(Locale.US, "%.2f %s", value, unit)
}

@Composable
private fun ReportRow(label: String, value: String) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
            Text(value, style = MaterialTheme.typography.bodyMedium)
        }
    }
}
