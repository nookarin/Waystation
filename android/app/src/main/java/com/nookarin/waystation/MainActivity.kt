package com.nookarin.waystation

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.webkit.WebView
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.nookarin.waystation.core.mobile.Mobile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { MaterialTheme { Surface(Modifier.fillMaxSize()) { App() } } }
    }
}

private fun enrollment(ctx: android.content.Context): JSONObject? =
    runCatching { JSONObject(Mobile.info(WaystationVpnService.stateDir(ctx).path)) }.getOrNull()

@Composable
private fun App() {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    var info by remember { mutableStateOf(enrollment(ctx)) }
    var board by remember { mutableStateOf(false) }

    when {
        info == null -> JoinScreen { info = enrollment(ctx) }
        board -> BoardScreen(info!!) { board = false }
        else -> HomeScreen(info!!, openBoard = { board = true }, left = { info = null })
    }
}

/** AND-3: sign in by scanning (or pasting) a ticket. */
@Composable
private fun JoinScreen(joined: () -> Unit) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    var ticket by remember { mutableStateOf("") }
    var name by remember { mutableStateOf(android.os.Build.MODEL.lowercase().replace(Regex("[^a-z0-9-]+"), "-").trim('-')) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    fun join(t: String) {
        busy = true
        error = null
        scope.launch {
            val r = withContext(Dispatchers.IO) {
                runCatching { Mobile.join(WaystationVpnService.stateDir(ctx).path, t.trim(), name.trim()) }
            }
            busy = false
            r.onSuccess { joined() }.onFailure { error = it.message }
        }
    }

    val scanner = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.let { ticket = it; join(it) }
    }

    Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Waystation", style = MaterialTheme.typography.headlineMedium)
        Text("Create a ticket on the Departures Board (Devices, then Add a device) and scan its QR code.")
        Button(onClick = {
            scanner.launch(ScanOptions().setPrompt("Scan your ticket").setBeepEnabled(false).setOrientationLocked(false)
                .setDesiredBarcodeFormats(ScanOptions.QR_CODE))
        }, enabled = !busy, modifier = Modifier.fillMaxWidth()) { Text("Scan ticket") }
        OutlinedTextField(name, { name = it }, label = { Text("Device name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(ticket, { ticket = it }, label = { Text("Or paste a ticket") }, modifier = Modifier.fillMaxWidth())
        OutlinedButton(onClick = { join(ticket) }, enabled = !busy && ticket.isNotBlank(), modifier = Modifier.fillMaxWidth()) {
            Text(if (busy) "Joining..." else "Join")
        }
        error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    }
}

/** AND-1/AND-3: the VPN toggle and what is connected. */
@Composable
private fun HomeScreen(info: JSONObject, openBoard: () -> Unit, left: () -> Unit) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    var on by remember { mutableStateOf(Status.running) }
    var status by remember { mutableStateOf<JSONObject?>(null) }

    val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) ctx.startService(Intent(ctx, WaystationVpnService::class.java))
        else on = false
    }

    fun setOn(want: Boolean) {
        on = want
        if (want) {
            val prepare = VpnService.prepare(ctx)
            if (prepare != null) permission.launch(prepare)
            else ctx.startService(Intent(ctx, WaystationVpnService::class.java))
        } else {
            ctx.startService(Intent(ctx, WaystationVpnService::class.java).setAction(WaystationVpnService.ACTION_STOP))
        }
    }

    LaunchedEffect(Unit) {
        while (true) {
            on = Status.running
            status = Status.json()?.let { runCatching { JSONObject(it) }.getOrNull() }
            delay(1000)
        }
    }

    val state = status?.optString("state") ?: if (on) "connecting" else "off"
    Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(info.getString("name"), style = MaterialTheme.typography.headlineMedium)
        Text("${info.getString("mesh_ip")} on ${info.getString("station")}")
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Connect to the mesh", style = MaterialTheme.typography.titleMedium)
            Switch(checked = on, onCheckedChange = { setOn(it) })
        }
        Text("Status: $state")
        status?.optString("detail")?.takeIf { it.isNotEmpty() }?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        Status.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        status?.optJSONArray("peers")?.let { peers ->
            if (peers.length() > 0) Text("Devices you can reach", style = MaterialTheme.typography.titleSmall)
            for (i in 0 until peers.length()) {
                val p = peers.getJSONObject(i)
                Text("${p.getString("name")}  ${p.getString("mesh_ip")}")
            }
        }
        Button(
            onClick = openBoard,
            enabled = on && info.optString("board").isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Open Departures Board") }
        if (info.optString("board").isEmpty()) {
            Text("This Station has no HTTPS Board, so it cannot be opened here. Open it in a browser instead.")
        }
        OutlinedButton(onClick = {
            setOn(false)
            Mobile.leave(WaystationVpnService.stateDir(ctx).path)
            left()
        }, modifier = Modifier.fillMaxWidth()) { Text("Leave this Station") }
    }
}

/** AND-3: the Departures Board in a WebView, trusting only the ticket's CA. */
@SuppressLint("SetJavaScriptEnabled")
@Composable
private fun BoardScreen(info: JSONObject, close: () -> Unit) {
    val url = info.getString("board")
    var pin by remember { mutableStateOf<PinnedCa?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var web by remember { mutableStateOf<WebView?>(null) }

    BackHandler { if (web?.canGoBack() == true) web?.goBack() else close() }

    LaunchedEffect(url) {
        val r = withContext(Dispatchers.IO) { runCatching { PinnedCa.fetch(url, info.getString("ca")) } }
        r.onSuccess { pin = it }.onFailure { error = it.message ?: "Could not reach the Board." }
    }

    Column(Modifier.fillMaxSize()) {
        when {
            error != null -> Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(error!!, color = MaterialTheme.colorScheme.error)
                Button(onClick = close) { Text("Back") }
            }
            pin == null -> Text("Connecting...", Modifier.padding(24.dp))
            else -> AndroidView(modifier = Modifier.fillMaxSize(), factory = { c ->
                WebView(c).apply {
                    settings.javaScriptEnabled = true
                    settings.domStorageEnabled = true
                    settings.allowFileAccess = false
                    settings.allowContentAccess = false
                    webViewClient = PinnedWebViewClient(pin!!, url)
                    web = this
                    loadUrl(url)
                }
            })
        }
    }
}
