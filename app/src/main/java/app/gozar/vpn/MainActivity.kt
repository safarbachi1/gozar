package app.gozar.vpn

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

private val GozarBg = Color(0xFFF8FAFC)
private val GozarCard = Color(0xFFFFFFFF)
private val GozarBorder = Color(0xFFE2E8F0)
private val GozarNavy = Color(0xFF0B2545)
private val GozarNavySoft = Color(0xFFEEF2F7)
private val GozarGreen = Color(0xFF15803D)
private val GozarGreenSoft = Color(0xFFECFDF5)
private val GozarRed = Color(0xFFB91C1C)
private val GozarMuted = Color(0xFF64748B)
private val GozarText = Color(0xFF0F172A)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(
                colorScheme = lightColorScheme(
                    primary = GozarNavy,
                    onPrimary = Color.White,
                    background = GozarBg,
                    surface = GozarCard,
                    onSurface = GozarText,
                    outline = GozarBorder
                )
            ) {
                GozarApp()
            }
        }
    }
}

@Composable
private fun GozarApp() {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val prefs = remember { ctx.getSharedPreferences("gozar_v5", Context.MODE_PRIVATE) }

    var settings by remember {
        mutableStateOf(
            ClientSettings(
                language = prefs.getString("language", "fa") ?: "fa",
                routingMode = prefs.getString("routingMode", "rule") ?: "rule",
                dnsPreset = prefs.getString("dnsPreset", "https://1.1.1.1/dns-query") ?: "https://1.1.1.1/dns-query",
                mixedPort = prefs.getInt("mixedPort", 10808),
                mtu = prefs.getInt("mtu", 1400),
                bypassIran = prefs.getBoolean("bypassIran", true),
                useRemoteIranRuleSets = prefs.getBoolean("useRemoteIranRuleSets", false),
                bypassLan = prefs.getBoolean("bypassLan", true),
                killSwitch = prefs.getBoolean("killSwitch", false),
                packAi = prefs.getBoolean("packAi", true),
                packDev = prefs.getBoolean("packDev", true),
                packGaming = prefs.getBoolean("packGaming", true),
                packStreaming = prefs.getBoolean("packStreaming", false),
                customProxyDomains = prefs.getString("customProxyDomains", "") ?: "",
                customDirectDomains = prefs.getString("customDirectDomains", "") ?: "",
                activeServerId = prefs.getString("activeServerId", "") ?: "",
                testUrl = prefs.getString("testUrl", RealUrlTester.DEFAULT_TEST_URL) ?: RealUrlTester.DEFAULT_TEST_URL
            )
        )
    }

    var servers by remember {
        val saved = prefs.getString("servers_json", null)
        val initial = if (!saved.isNullOrBlank()) {
            UriParser.serversFromJson(saved)
        } else {
            try {
                UriParser.serversFromJson(ctx.assets.open("servers.json").bufferedReader().use { it.readText() })
            } catch (_: Exception) {
                emptyList()
            }
        }
        mutableStateOf(initial)
    }

    var sources by remember { mutableStateOf(AntiSanctionData.defaultSources) }
    var endpoints by remember { mutableStateOf(AntiSanctionData.aiEndpoints) }
    val vpnStatus by VpnState.status.collectAsState()
    val vpnError by VpnState.errorMessage.collectAsState()
    val connectedSince by VpnState.connectedSince.collectAsState()
    val coreVersion by VpnState.coreVersion.collectAsState()
    val logs by VpnState.logs.collectAsState()
    var tab by remember { mutableIntStateOf(0) }
    var isFetching by remember { mutableStateOf(false) }
    var isTesting by remember { mutableStateOf(false) }
    var testProgress by remember { mutableStateOf("") }
    var showImportDialog by remember { mutableStateOf(false) }
    var elapsedSec by remember { mutableLongStateOf(0L) }

    LaunchedEffect(vpnStatus, connectedSince) {
        if (vpnStatus == VpnStatus.CONNECTED && connectedSince > 0L) {
            while (true) {
                elapsedSec = ((System.currentTimeMillis() - connectedSince) / 1000L).coerceAtLeast(0L)
                delay(1000L)
            }
        } else {
            elapsedSec = 0L
        }
    }

    val isFa = settings.language == "fa"
    val layoutDir = if (isFa) LayoutDirection.Rtl else LayoutDirection.Ltr

    fun addLog(msg: String) {
        VpnState.log(msg)
    }

    fun persistSettings(next: ClientSettings) {
        settings = next
        prefs.edit()
            .putString("language", next.language)
            .putString("routingMode", next.routingMode)
            .putString("dnsPreset", next.dnsPreset)
            .putInt("mixedPort", next.mixedPort)
            .putInt("mtu", next.mtu)
            .putBoolean("bypassIran", next.bypassIran)
            .putBoolean("useRemoteIranRuleSets", next.useRemoteIranRuleSets)
            .putBoolean("bypassLan", next.bypassLan)
            .putBoolean("killSwitch", next.killSwitch)
            .putBoolean("packAi", next.packAi)
            .putBoolean("packDev", next.packDev)
            .putBoolean("packGaming", next.packGaming)
            .putBoolean("packStreaming", next.packStreaming)
            .putString("customProxyDomains", next.customProxyDomains)
            .putString("customDirectDomains", next.customDirectDomains)
            .putString("activeServerId", next.activeServerId)
            .putString("testUrl", next.testUrl)
            .apply()
    }

    fun persistServers(next: List<ServerEntry>) {
        servers = next
        prefs.edit().putString("servers_json", UriParser.serversToJson(next)).apply()
    }

    val activeServer = servers.firstOrNull { it.id == settings.activeServerId } ?: servers.firstOrNull()

    fun copyText(label: String, text: String) {
        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(ctx, if (isFa) "کپی شد" else "Copied", Toast.LENGTH_SHORT).show()
    }

    fun shareConfigJson(target: ServerEntry?) {
        if (target == null) {
            Toast.makeText(ctx, if (isFa) "ابتدا سروری انتخاب کنید" else "Select a server first", Toast.LENGTH_SHORT).show()
            return
        }
        try {
            val json = ConfigBuilder.buildSingBoxConfig(target, settings, includeTun = true)
            val file = File(ctx.cacheDir, "gozar-config.json")
            file.writeText(json, Charsets.UTF_8)
            val uri: Uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.fileprovider", file)
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "application/json"
                putExtra(Intent.EXTRA_STREAM, uri)
                putExtra(Intent.EXTRA_SUBJECT, "Gozar sing-box config.json")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            ctx.startActivity(Intent.createChooser(intent, if (isFa) "اشتراک‌گذاری config.json" else "Share config.json"))
            addLog("Exported config.json for ${target.name} (${settings.routingMode})")
        } catch (e: Exception) {
            addLog("Export failed: ${e.message}")
            Toast.makeText(ctx, "Export failed", Toast.LENGTH_SHORT).show()
        }
    }

    fun startVpnServiceFor(target: ServerEntry) {
        try {
            if (!ConfigBuilder.isSupportedNode(target)) {
                val msg = if (isFa) "این کانفیگ ناقص یا نامعتبر است؛ سرور دیگری انتخاب کنید." else "Invalid or unsupported config; pick another server."
                VpnState.setStatus(VpnStatus.ERROR, target.name, msg)
                addLog("Unsupported config: ${target.protocol} ${target.host}:${target.port}")
                Toast.makeText(ctx, msg, Toast.LENGTH_LONG).show()
                return
            }
            val json = ConfigBuilder.buildSingBoxConfig(target, settings, includeTun = true)
            File(ctx.filesDir, GozarVpnService.CONFIG_FILE_NAME).writeText(json, Charsets.UTF_8)
            val startIntent = Intent(ctx, GozarVpnService::class.java).apply {
                action = GozarVpnService.ACTION_START
                putExtra(GozarVpnService.EXTRA_SERVER_NAME, target.name)
            }
            ContextCompat.startForegroundService(ctx, startIntent)
            addLog("Starting VPN profile for ${target.name} (${settings.routingMode})...")
        } catch (e: Exception) {
            val msg = e.message ?: "Start failed"
            VpnState.setStatus(VpnStatus.ERROR, target.name, msg)
            addLog("Start failed: $msg")
            Toast.makeText(ctx, msg, Toast.LENGTH_LONG).show()
        }
    }

    fun stopVpnService() {
        val stopIntent = Intent(ctx, GozarVpnService::class.java).apply {
            action = GozarVpnService.ACTION_STOP
        }
        try {
            ctx.startService(stopIntent)
        } catch (_: Exception) {}
    }

    var pendingServer by remember { mutableStateOf<ServerEntry?>(null) }

    val notifPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ -> }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val target = pendingServer ?: activeServer
        if (result.resultCode == Activity.RESULT_OK && target != null) {
            startVpnServiceFor(target)
        } else {
            addLog("VPN permission denied by user.")
            Toast.makeText(
                ctx,
                if (isFa) "مجوز ساخت پروفایل VPN داده نشد" else "VPN permission was denied",
                Toast.LENGTH_SHORT
            ).show()
        }
    }

    fun toggleVpn() {
        if (vpnStatus == VpnStatus.CONNECTED || vpnStatus == VpnStatus.CONNECTING) {
            stopVpnService()
            return
        }
        val target = activeServer
        if (target == null) {
            Toast.makeText(ctx, if (isFa) "ابتدا سروری اضافه کنید" else "Add a server first", Toast.LENGTH_SHORT).show()
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                try { notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS) } catch (_: Exception) {}
            }
        }
        pendingServer = target
        val prep = VpnService.prepare(ctx)
        if (prep != null) {
            vpnPermissionLauncher.launch(prep)
        } else {
            startVpnServiceFor(target)
        }
    }

    fun sortServers(list: List<ServerEntry>): List<ServerEntry> {
        return list.sortedWith(
            compareBy<ServerEntry> {
                when {
                    it.status == "google" && it.latencyMs > 0 -> 0
                    it.status == "tcp" && it.latencyMs > 0 -> 1
                    it.status == "fail" -> 3
                    else -> 2
                }
            }.thenBy { if (it.latencyMs > 0) it.latencyMs else 999999 }
        )
    }

    fun runTcpPing(batch: List<ServerEntry>) {
        if (isTesting || batch.isEmpty()) return
        isTesting = true
        val total = batch.size
        testProgress = if (isFa) "تست TCP: 0/$total…" else "TCP ping: 0/$total…"
        addLog("Testing parallel TCP ping for $total servers...")
        scope.launch {
            val results = ConcurrentHashMap<String, Int>()
            val done = AtomicInteger(0)
            val okCountRef = AtomicInteger(0)
            withContext(Dispatchers.IO) {
                val pool = Executors.newFixedThreadPool(minOf(12, total.coerceAtLeast(1)))
                try {
                    for (s in batch) {
                        pool.execute {
                            val start = System.currentTimeMillis()
                            val ok = try {
                                Socket().use { sock ->
                                    sock.connect(InetSocketAddress(s.host, s.port), 1200)
                                }
                                true
                            } catch (_: Exception) {
                                false
                            }
                            val ms = if (ok) (System.currentTimeMillis() - start).toInt().coerceAtLeast(1) else -1
                            results[s.id] = ms
                            val curOk = if (ok) okCountRef.incrementAndGet() else okCountRef.get()
                            val curDone = done.incrementAndGet()
                            scope.launch(Dispatchers.Main) {
                                testProgress = if (isFa) {
                                    "تست TCP: $curDone/$total ($curOk سالم)…"
                                } else {
                                    "TCP ping: $curDone/$total ($curOk OK)…"
                                }
                            }
                        }
                    }
                    pool.shutdown()
                    pool.awaitTermination((total.toLong() * 200L + 5000L).coerceAtLeast(8000L), TimeUnit.MILLISECONDS)
                } catch (_: Exception) {
                    pool.shutdownNow()
                }
            }
            val updated = sortServers(
                servers.map { s ->
                    val r = results[s.id]
                    if (r == null) s else s.copy(latencyMs = r, status = if (r > 0) "tcp" else "fail")
                }
            )
            persistServers(updated)
            val okCount = results.values.count { it > 0 }
            addLog("TCP ping complete: $okCount/$total reachable.")
            testProgress = ""
            isTesting = false
        }
    }

    fun runRealGoogleTest(batch: List<ServerEntry>) {
        if (isTesting || batch.isEmpty()) return
        val targetUrl = settings.testUrl.trim().ifBlank { RealUrlTester.DEFAULT_TEST_URL }
        isTesting = true
        testProgress = if (isFa) "تست واقعی گوگل: 0/${batch.size}…" else "Google test: 0/${batch.size}…"
        addLog("Real URL test ($targetUrl) on ${batch.size} server(s)...")
        scope.launch {
            val results = withContext(Dispatchers.IO) {
                RealUrlTester.probeBatch(ctx, batch, targetUrl, timeoutMs = 3800) { done, total, okCount ->
                    scope.launch(Dispatchers.Main) {
                        testProgress = if (isFa) {
                            "تست گوگل: $done/$total ($okCount سالم)…"
                        } else {
                            "Google test: $done/$total ($okCount OK)…"
                        }
                    }
                }
            }
            val updated = sortServers(
                servers.map { s ->
                    val r = results[s.id]
                    if (r == null) s else s.copy(latencyMs = r, status = if (r > 0) "google" else "fail")
                }
            )
            persistServers(updated)
            val okCount = results.values.count { it > 0 }
            addLog("Real Google test complete: $okCount/${batch.size} passed.")
            Toast.makeText(
                ctx,
                if (isFa) "$okCount از ${batch.size} سرور از گوگل پاسخ گرفتند" else "$okCount/${batch.size} servers passed Google test",
                Toast.LENGTH_SHORT
            ).show()
            testProgress = ""
            isTesting = false
        }
    }

    fun runAiEndpointTest() {
        if (isTesting) return
        isTesting = true
        endpoints = endpoints.map { it.copy(statusText = "...", latencyMs = -1, ok = false) }
        addLog(if (vpnStatus == VpnStatus.CONNECTED) "Checking AI endpoints through VPN tunnel..." else "Checking AI endpoints directly...")
        scope.launch {
            val next = mutableListOf<EndpointResult>()
            val useTunnel = vpnStatus == VpnStatus.CONNECTED
            withContext(Dispatchers.IO) {
                val proxy = if (useTunnel) Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", settings.mixedPort)) else Proxy.NO_PROXY
                for (ep in AntiSanctionData.aiEndpoints) {
                    val start = System.currentTimeMillis()
                    var ok = false
                    var text = "Timeout"
                    try {
                        val conn = (URL(ep.url).openConnection(proxy) as HttpURLConnection).apply {
                            requestMethod = "HEAD"
                            connectTimeout = 5000
                            readTimeout = 5000
                            instanceFollowRedirects = false
                            setRequestProperty("User-Agent", "GozarAndroid/5.0")
                        }
                        val code = conn.responseCode
                        conn.disconnect()
                        ok = code in 200..399 || code == 401 || code == 405 || code == 429
                        text = if (code == 403) "Blocked (403)" else "OK ($code)"
                    } catch (e: Exception) {
                        text = "Err"
                    }
                    val ms = (System.currentTimeMillis() - start).toInt()
                    next.add(ep.copy(ok = ok, statusText = text, latencyMs = ms))
                }
            }
            endpoints = next
            val okCount = next.count { it.ok }
            addLog("AI endpoint check: $okCount/${next.size} reachable.")
            isTesting = false
        }
    }

    fun fetchEnabledSources() {
        if (isFetching) return
        val enabled = sources.filter { it.enabled }
        if (enabled.isEmpty()) return
        isFetching = true
        addLog("Fetching ${enabled.size} GitHub sources...")
        scope.launch {
            var totalAdded = 0
            val existingIds = servers.map { it.id }.toMutableSet()
            val addedList = mutableListOf<ServerEntry>()
            val statusMap = mutableMapOf<String, String>()
            withContext(Dispatchers.IO) {
                for (src in enabled) {
                    try {
                        val conn = (URL(src.url).openConnection() as HttpURLConnection).apply {
                            connectTimeout = 7000
                            readTimeout = 9000
                            setRequestProperty("User-Agent", "GozarAndroid/5.0")
                        }
                        val raw = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                        conn.disconnect()
                        val parsed = UriParser.parseText(raw, "github", src.defaultCountry, limit = 80)
                        var added = 0
                        for (n in parsed) {
                            if (existingIds.add(n.id)) {
                                addedList.add(n)
                                added++
                            }
                        }
                        totalAdded += added
                        statusMap[src.url] = "OK (+$added)"
                    } catch (_: Exception) {
                        statusMap[src.url] = "Error"
                    }
                }
            }
            sources = sources.map { src -> statusMap[src.url]?.let { src.copy(lastStatus = it) } ?: src }
            if (addedList.isNotEmpty()) {
                val combined = addedList + servers
                persistServers(combined)
                if (settings.activeServerId.isBlank()) {
                    persistSettings(settings.copy(activeServerId = combined.first().id))
                }
            }
            addLog("Fetch complete: +$totalAdded new servers.")
            Toast.makeText(ctx, if (isFa) "$totalAdded سرور جدید اضافه شد" else "Added $totalAdded servers", Toast.LENGTH_SHORT).show()
            isFetching = false
        }
    }

    CompositionLocalProvider(LocalLayoutDirection provides layoutDir) {
        Scaffold(
            containerColor = GozarBg,
            topBar = {
                Surface(color = GozarCard, shadowElevation = 0.dp) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(width = 0.5.dp, color = GozarBorder)
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column {
                            Text(
                                text = if (isFa) "گذر" else "Gozar",
                                fontSize = 19.sp,
                                fontWeight = FontWeight.Bold,
                                color = GozarNavy
                            )
                            Text(
                                text = if (isFa) "ضدتحریم و وی‌پی‌ان سبک • v5" else "Lightweight VPN & Anti-Sanction • v5",
                                fontSize = 11.sp,
                                color = GozarMuted
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                            OutlinedButton(
                                onClick = { persistSettings(settings.copy(language = if (isFa) "en" else "fa")) },
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, GozarBorder),
                                modifier = Modifier.height(34.dp)
                            ) {
                                Text(if (isFa) "EN" else "فا", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = GozarNavy)
                            }
                            IconButton(onClick = { showImportDialog = true }, modifier = Modifier.size(34.dp)) {
                                Icon(Icons.Rounded.AddCircleOutline, contentDescription = "Import", tint = GozarNavy)
                            }
                        }
                    }
                }
            },
            bottomBar = {
                NavigationBar(containerColor = GozarCard, tonalElevation = 0.dp) {
                    val items = listOf(
                        Triple(0, Icons.Rounded.Home, if (isFa) "خانه" else "Home"),
                        Triple(1, Icons.Rounded.Shield, if (isFa) "ضدتحریم" else "Anti-Sanction"),
                        Triple(2, Icons.Rounded.Dns, if (isFa) "پراکسی‌ها" else "Proxies"),
                        Triple(3, Icons.Rounded.CloudDownload, if (isFa) "منابع" else "Sources"),
                        Triple(4, Icons.Rounded.Settings, if (isFa) "تنظیمات" else "Settings")
                    )
                    items.forEach { (idx, icon, label) ->
                        NavigationBarItem(
                            selected = tab == idx,
                            onClick = { tab = idx },
                            icon = { Icon(icon, contentDescription = label, modifier = Modifier.size(21.dp)) },
                            label = { Text(label, fontSize = 10.sp, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = GozarNavy,
                                selectedTextColor = GozarNavy,
                                indicatorColor = GozarNavySoft,
                                unselectedIconColor = GozarMuted,
                                unselectedTextColor = GozarMuted
                            )
                        )
                    }
                }
            }
        ) { pad ->
            Box(modifier = Modifier.fillMaxSize().padding(pad)) {
                when (tab) {
                    0 -> HomeTab(
                        isFa = isFa,
                        settings = settings,
                        active = activeServer,
                        serverCount = servers.size,
                        vpnStatus = vpnStatus,
                        vpnError = vpnError,
                        elapsedSec = elapsedSec,
                        coreVersion = coreVersion,
                        isTesting = isTesting,
                        onToggleConnect = { toggleVpn() },
                        onModeChange = {
                            persistSettings(settings.copy(routingMode = it))
                            if (vpnStatus == VpnStatus.CONNECTED && activeServer != null) {
                                startVpnServiceFor(activeServer)
                            }
                        },
                        onIranToggle = {
                            persistSettings(settings.copy(bypassIran = it))
                            if (vpnStatus == VpnStatus.CONNECTED && activeServer != null) {
                                startVpnServiceFor(activeServer)
                            }
                        },
                        onPickFastest = {
                            val fast = servers.filter { it.status == "google" && it.latencyMs > 0 }.minByOrNull { it.latencyMs }
                                ?: servers.filter { it.latencyMs > 0 }.minByOrNull { it.latencyMs }
                            if (fast != null) {
                                persistSettings(settings.copy(activeServerId = fast.id))
                                val tag = if (fast.status == "google") "Google" else "TCP"
                                Toast.makeText(ctx, "${fast.name} ($tag ${fast.latencyMs}ms)", Toast.LENGTH_SHORT).show()
                                if (vpnStatus == VpnStatus.CONNECTED) startVpnServiceFor(fast)
                            } else {
                                runRealGoogleTest(servers.take(15))
                            }
                        },
                        testProgress = testProgress,
                        onTestActiveGoogle = {
                            if (activeServer != null) {
                                runRealGoogleTest(listOf(activeServer))
                            }
                        },
                        onOpenAntiSanction = { tab = 1 },
                        onOpenProxies = { tab = 2 }
                    )
                    1 -> AntiSanctionTab(
                        isFa = isFa,
                        settings = settings,
                        endpoints = endpoints,
                        isTesting = isTesting,
                        onUpdate = { persistSettings(it) },
                        onTestEndpoints = { runAiEndpointTest() },
                        onShareConfig = {
                            if (vpnStatus == VpnStatus.CONNECTED && activeServer != null) {
                                startVpnServiceFor(activeServer)
                            } else {
                                shareConfigJson(activeServer)
                            }
                        }
                    )
                    2 -> ProxiesTab(
                        isFa = isFa,
                        servers = servers,
                        activeId = activeServer?.id ?: "",
                        isTesting = isTesting,
                        testProgress = testProgress,
                        onSelect = { id ->
                            persistSettings(settings.copy(activeServerId = id))
                            if (vpnStatus == VpnStatus.CONNECTED) {
                                servers.firstOrNull { it.id == id }?.let { startVpnServiceFor(it) }
                            }
                            tab = 0
                        },
                        onGoogleTestBatch = { batch -> runRealGoogleTest(batch) },
                        onPingBatch = { batch -> runTcpPing(batch) },
                        onDropFailed = {
                            val kept = servers.filter { it.status != "fail" }
                            persistServers(kept)
                            addLog("Dropped failed servers. Remaining: ${kept.size}")
                        },
                        onDelete = { id -> persistServers(servers.filterNot { it.id == id }) },
                        onCopyUri = { copyText("uri", it) },
                        onImportClick = { showImportDialog = true }
                    )
                    3 -> SourcesTab(
                        isFa = isFa,
                        sources = sources,
                        isFetching = isFetching,
                        onToggle = { url, enabled ->
                            sources = sources.map { if (it.url == url) it.copy(enabled = enabled) else it }
                        },
                        onAdd = { name, url ->
                            sources = listOf(SubSource(name, url, true, "", "Custom")) + sources
                            addLog("Added custom source: $name")
                        },
                        onRemove = { url -> sources = sources.filterNot { it.url == url } },
                        onFetchAll = { fetchEnabledSources() }
                    )
                    4 -> SettingsTab(
                        isFa = isFa,
                        settings = settings,
                        active = activeServer,
                        logs = logs,
                        onUpdate = { persistSettings(it) },
                        onCopyConfig = {
                            if (activeServer != null) copyText("config.json", ConfigBuilder.buildSingBoxConfig(activeServer, settings, includeTun = true))
                        },
                        onShareConfig = { shareConfigJson(activeServer) },
                        onClearLogs = { VpnState.clearLogs() }
                    )
                }
            }
        }

        if (showImportDialog) {
            ImportDialog(
                isFa = isFa,
                onDismiss = { showImportDialog = false },
                onImport = { raw ->
                    val parsed = UriParser.parseText(raw, "manual", limit = 200)
                    val existing = servers.map { it.id }.toSet()
                    val fresh = parsed.filter { it.id !in existing }
                    if (fresh.isNotEmpty()) {
                        val combined = fresh + servers
                        persistServers(combined)
                        if (settings.activeServerId.isBlank()) {
                            persistSettings(settings.copy(activeServerId = combined.first().id))
                        }
                        addLog("Imported ${fresh.size} manual servers.")
                    }
                    Toast.makeText(ctx, if (isFa) "${fresh.size} کانفیگ وارد شد" else "Imported ${fresh.size} configs", Toast.LENGTH_SHORT).show()
                    showImportDialog = false
                }
            )
        }
    }
}

@Composable
private fun GozarCardBox(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = GozarCard,
        shape = RoundedCornerShape(18.dp),
        border = BorderStroke(1.dp, GozarBorder)
    ) {
        Column(modifier = Modifier.padding(16.dp), content = content)
    }
}

@Composable
private fun HomeTab(
    isFa: Boolean,
    settings: ClientSettings,
    active: ServerEntry?,
    serverCount: Int,
    vpnStatus: VpnStatus,
    vpnError: String,
    elapsedSec: Long,
    coreVersion: String,
    isTesting: Boolean,
    testProgress: String,
    onToggleConnect: () -> Unit,
    onModeChange: (String) -> Unit,
    onIranToggle: (Boolean) -> Unit,
    onPickFastest: () -> Unit,
    onTestActiveGoogle: () -> Unit,
    onOpenAntiSanction: () -> Unit,
    onOpenProxies: () -> Unit
) {
    val isConnected = vpnStatus == VpnStatus.CONNECTED
    val isConnecting = vpnStatus == VpnStatus.CONNECTING
    val isError = vpnStatus == VpnStatus.ERROR
    val targetRing = when {
        isConnected -> GozarGreen
        isConnecting -> Color(0xFF0284C7)
        isError -> GozarRed
        else -> GozarBorder
    }
    val targetBg = when {
        isConnected -> GozarGreenSoft
        isConnecting -> Color(0xFFF0F9FF)
        isError -> Color(0xFFFEF2F2)
        else -> GozarCard
    }
    val targetIcon = when {
        isConnected -> GozarGreen
        isConnecting -> Color(0xFF0284C7)
        isError -> GozarRed
        else -> GozarNavy
    }
    val ringColor by animateColorAsState(targetRing, label = "ring")
    val btnBg by animateColorAsState(targetBg, label = "bg")
    val iconColor by animateColorAsState(targetIcon, label = "ic")
    val timerText = String.format(Locale.ROOT, "%02d:%02d", elapsedSec / 60L, elapsedSec % 60L)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // Quick Mode Row
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            listOf(
                "rule" to if (isFa) "هوشمند (ایران مستقیم)" else "Smart (Iran Direct)",
                "anti-sanction" to if (isFa) "فقط ضدتحریم (AI Flow)" else "Anti-Sanction Only",
                "global" to if (isFa) "کامل" else "Global",
                "direct" to if (isFa) "مستقیم" else "Direct"
            ).forEach { (id, lbl) ->
                FilterChip(
                    selected = settings.routingMode == id,
                    onClick = { onModeChange(id) },
                    label = { Text(lbl, fontSize = 11.sp, maxLines = 1) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = GozarNavy,
                        selectedLabelColor = Color.White
                    )
                )
            }
        }

        // Giant Connect Circle
        GozarCardBox {
            Column(
                modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Box(
                    modifier = Modifier
                        .size(164.dp)
                        .shadow(if (isConnected) 10.dp else 4.dp, CircleShape)
                        .clip(CircleShape)
                        .background(btnBg)
                        .border(width = 8.dp, color = ringColor, shape = CircleShape)
                        .clickable { onToggleConnect() },
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        if (isConnecting) {
                            CircularProgressIndicator(
                                color = iconColor,
                                strokeWidth = 4.dp,
                                modifier = Modifier.size(46.dp)
                            )
                        } else {
                            Icon(
                                imageVector = Icons.Rounded.PowerSettingsNew,
                                contentDescription = "Connect",
                                tint = iconColor,
                                modifier = Modifier.size(54.dp)
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = when (vpnStatus) {
                                VpnStatus.CONNECTED -> if (isFa) "متصل" else "CONNECTED"
                                VpnStatus.CONNECTING -> if (isFa) "در حال اتصال" else "CONNECTING"
                                VpnStatus.ERROR -> if (isFa) "خطا" else "RETRY"
                                VpnStatus.DISCONNECTED -> if (isFa) "اتصال" else "CONNECT"
                            },
                            fontWeight = FontWeight.Bold,
                            fontSize = 13.sp,
                            color = iconColor
                        )
                        if (isConnected) {
                            Text(
                                text = timerText,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                color = GozarGreen
                            )
                        }
                    }
                }
                Spacer(Modifier.height(14.dp))
                Text(
                    text = when (vpnStatus) {
                        VpnStatus.CONNECTED -> if (isFa) "تونل داخلی فعال است • $coreVersion" else "VPN tunnel active • $coreVersion"
                        VpnStatus.CONNECTING -> if (isFa) "در حال برقراری تونل امن اندروید…" else "Establishing Android VPN tunnel…"
                        VpnStatus.ERROR -> if (vpnError.isNotBlank()) vpnError else (if (isFa) "خطا در اتصال؛ سرور دیگری را امتحان کنید" else "Connection error; try another server")
                        VpnStatus.DISCONNECTED -> if (isFa) "آماده اتصال مستقیم با هسته داخلی $coreVersion" else "Tap to connect using built-in $coreVersion"
                    },
                    fontSize = 12.sp,
                    color = when (vpnStatus) {
                        VpnStatus.CONNECTED -> GozarGreen
                        VpnStatus.CONNECTING -> Color(0xFF0284C7)
                        VpnStatus.ERROR -> GozarRed
                        VpnStatus.DISCONNECTED -> GozarMuted
                    },
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }

        // Active Server Card
        GozarCardBox(modifier = Modifier.clickable { onOpenProxies() }) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = active?.let { "${CountryHelper.flag(it.countryCode)} ${it.name}" }
                            ?: (if (isFa) "سروری انتخاب نشده" else "No server selected"),
                        fontWeight = FontWeight.Bold,
                        fontSize = 14.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        color = GozarText
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = active?.let {
                            val lat = when {
                                it.status == "google" && it.latencyMs > 0 -> "Google ${it.latencyMs}ms"
                                it.status == "tcp" && it.latencyMs > 0 -> "TCP ${it.latencyMs}ms"
                                it.latencyMs > 0 -> "${it.latencyMs}ms"
                                else -> it.status
                            }
                            "${it.protocol.uppercase(Locale.ROOT)} • ${it.typeInfo} • $lat • $serverCount nodes"
                        } ?: (if (isFa) "از تب منابع یا + کانفیگ اضافه کنید" else "Fetch GitHub sources or tap +"),
                        fontSize = 12.sp,
                        color = GozarMuted
                    )
                }
                Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = GozarMuted)
            }
        }

        // Iran Direct Toggle
        GozarCardBox {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        if (isFa) "عبور مستقیم سایت‌های ایرانی (.ir و بانک‌ها)" else "Bypass Iran Directly (.ir & local banks)",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = GozarNavy
                    )
                    Text(
                        if (isFa) "قوانین آفلاین، بدون افت سرعت برای سایت‌های داخلی" else "Instant offline rules for local traffic",
                        fontSize = 11.sp,
                        color = GozarMuted
                    )
                }
                Switch(
                    checked = settings.bypassIran,
                    onCheckedChange = onIranToggle,
                    colors = SwitchDefaults.colors(checkedTrackColor = GozarNavy)
                )
            }
        }

        // Action Buttons
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Button(
                onClick = onPickFastest,
                enabled = !isTesting,
                modifier = Modifier.weight(1f).height(44.dp),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(containerColor = GozarNavy)
            ) {
                Text(if (isFa) "سریع‌ترین سرور" else "Auto-Fastest", fontSize = 12.sp)
            }
            OutlinedButton(
                onClick = onTestActiveGoogle,
                enabled = !isTesting && active != null,
                modifier = Modifier.weight(1f).height(44.dp),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, GozarGreen)
            ) {
                Text(if (isFa) "تست واقعی گوگل" else "Test Google", fontSize = 12.sp, color = GozarGreen, fontWeight = FontWeight.SemiBold)
            }
        }
        OutlinedButton(
            onClick = onOpenAntiSanction,
            modifier = Modifier.fillMaxWidth().height(40.dp),
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(1.dp, GozarBorder)
        ) {
            Text(if (isFa) "مرکز ضدتحریم و تست سایت‌های AI" else "Anti-Sanction & AI Flow", fontSize = 12.sp, color = GozarNavy)
        }
        if (testProgress.isNotBlank()) {
            Text(
                text = testProgress,
                fontSize = 11.5.sp,
                color = GozarGreen,
                fontWeight = FontWeight.Medium
            )
        }
    }
}

@Composable
private fun AntiSanctionTab(
    isFa: Boolean,
    settings: ClientSettings,
    endpoints: List<EndpointResult>,
    isTesting: Boolean,
    onUpdate: (ClientSettings) -> Unit,
    onTestEndpoints: () -> Unit,
    onShareConfig: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        GozarCardBox {
            Text(
                if (isFa) "مرکز ضدتحریم و AI Flow" else "Anti-Sanction & AI Flow Center",
                fontWeight = FontWeight.Bold,
                fontSize = 15.sp,
                color = GozarNavy
            )
            Spacer(Modifier.height(4.dp))
            Text(
                if (isFa) "۱۰۰٪ آفلاین و خصوصی (بدون تله‌متری و ردیابی). ابزارهای هوش مصنوعی، برنامه‌نویسی و بازی بدون نیاز به برنامه جانبی."
                else "100% offline & private (zero telemetry). Open AI, dev, gaming & sanctioned platforms cleanly.",
                fontSize = 11.5.sp,
                color = GozarMuted
            )
        }

        // DNS Presets
        GozarCardBox {
            Text(if (isFa) "دی‌ان‌اس‌های ضدتحریم" else "Anti-Sanction DNS Presets", fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = GozarText)
            Spacer(Modifier.height(8.dp))
            AntiSanctionData.dnsOptions.forEach { d ->
                val selected = settings.dnsPreset == d.url
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(if (selected) GozarNavySoft else Color.Transparent)
                        .clickable { onUpdate(settings.copy(dnsPreset = d.url)) }
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    RadioButton(selected = selected, onClick = { onUpdate(settings.copy(dnsPreset = d.url)) })
                    Column(modifier = Modifier.weight(1f)) {
                        Text(if (isFa) d.labelFa else d.labelEn, fontSize = 12.5.sp, fontWeight = FontWeight.Medium)
                        Text(d.url, fontSize = 10.5.sp, color = GozarMuted, fontFamily = FontFamily.Monospace)
                    }
                }
            }
        }

        // Domain Packs
        GozarCardBox {
            Text(if (isFa) "بسته‌های دامنه‌های تحریمی" else "Sanctioned Domain Packs", fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = GozarText)
            Spacer(Modifier.height(6.dp))
            PackSwitch(if (isFa) "هوش مصنوعی و Antigravity" else "AI & Antigravity", "Gemini, AI Studio, ChatGPT, Claude, Cursor", settings.packAi) { onUpdate(settings.copy(packAi = it)) }
            PackSwitch(if (isFa) "برنامه‌نویسی و کلود" else "Dev & Cloud", "GitHub, Docker, npm, PyPI, Firebase, GCP", settings.packDev) { onUpdate(settings.copy(packDev = it)) }
            PackSwitch(if (isFa) "بازی و صوت" else "Gaming & Voice", "Steam, Epic, Riot, Discord, Xbox, Roblox", settings.packGaming) { onUpdate(settings.copy(packGaming = it)) }
            PackSwitch(if (isFa) "استریم و رسانه" else "Media & Social", "YouTube, Spotify, Netflix, Reddit, X", settings.packStreaming) { onUpdate(settings.copy(packStreaming = it)) }
            PackSwitch(if (isFa) "عبور مستقیم ایران (.ir)" else "Iran Direct Bypass", ".ir domains & local banking/services", settings.bypassIran) { onUpdate(settings.copy(bypassIran = it)) }
        }

        // Custom Domains
        GozarCardBox {
            Text(if (isFa) "دامنه‌های دلخواه (هر دامنه در یک خط)" else "Custom Domains (one per line)", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = settings.customProxyDomains,
                onValueChange = { onUpdate(settings.copy(customProxyDomains = it)) },
                label = { Text(if (isFa) "از تونل (ضدتحریم)" else "Proxy (Anti-Sanction)", fontSize = 11.sp) },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = settings.customDirectDomains,
                onValueChange = { onUpdate(settings.copy(customDirectDomains = it)) },
                label = { Text(if (isFa) "مستقیم (بایپس)" else "Direct Bypass", fontSize = 11.sp) },
                modifier = Modifier.fillMaxWidth(),
                minLines = 2
            )
        }

        // AI Endpoint Tester
        GozarCardBox {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(if (isFa) "تست واقعی سایت‌های AI" else "AI Endpoint Check", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                Button(
                    onClick = onTestEndpoints,
                    enabled = !isTesting,
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                    modifier = Modifier.height(34.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = GozarNavy)
                ) {
                    Text(if (isFa) "تست" else "Test", fontSize = 11.5.sp)
                }
            }
            Spacer(Modifier.height(8.dp))
            endpoints.forEach { ep ->
                Row(
                    modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(ep.name, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    Text(
                        text = if (ep.latencyMs >= 0) "${ep.statusText} • ${ep.latencyMs}ms" else ep.statusText,
                        fontSize = 11.sp,
                        color = if (ep.ok) GozarGreen else if (ep.statusText == "Pending" || ep.statusText == "...") GozarMuted else GozarRed,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = onShareConfig,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, GozarBorder)
            ) {
                Text(if (isFa) "اعمال روی هسته داخلی" else "Apply to Built-in Core", fontSize = 12.sp, color = GozarNavy)
            }
        }
    }
}

@Composable
private fun PackSwitch(title: String, desc: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, fontSize = 12.5.sp, fontWeight = FontWeight.Medium, color = GozarText)
            Text(desc, fontSize = 10.5.sp, color = GozarMuted)
        }
        Switch(checked = checked, onCheckedChange = onChange, colors = SwitchDefaults.colors(checkedTrackColor = GozarNavy))
    }
}

@Composable
private fun ProxiesTab(
    isFa: Boolean,
    servers: List<ServerEntry>,
    activeId: String,
    isTesting: Boolean,
    testProgress: String,
    onSelect: (String) -> Unit,
    onGoogleTestBatch: (List<ServerEntry>) -> Unit,
    onPingBatch: (List<ServerEntry>) -> Unit,
    onDropFailed: () -> Unit,
    onDelete: (String) -> Unit,
    onCopyUri: (String) -> Unit,
    onImportClick: () -> Unit
) {
    var search by remember { mutableStateOf("") }
    var country by remember { mutableStateOf("ALL") }
    var proto by remember { mutableStateOf("ALL") }
    var statusFilter by remember { mutableStateOf("ALL") }

    val countries = remember(servers) {
        listOf("ALL") + servers.map { it.countryCode }.distinct().sorted()
    }
    val protos = listOf("ALL", "vless", "vmess", "trojan", "ss", "hy2", "tuic", "wireguard")
    val statuses = listOf(
        "ALL" to (if (isFa) "همه" else "All"),
        "google" to (if (isFa) "تایید گوگل" else "Google OK"),
        "tcp" to "TCP",
        "fail" to (if (isFa) "خراب" else "Fail")
    )

    val filtered = remember(servers, search, country, proto, statusFilter) {
        val q = search.trim().lowercase(Locale.ROOT)
        servers.filter { s ->
            (country == "ALL" || s.countryCode == country) &&
                (proto == "ALL" || s.protocol == proto) &&
                (statusFilter == "ALL" || s.status == statusFilter) &&
                (q.isBlank() || s.name.lowercase(Locale.ROOT).contains(q) || s.host.lowercase(Locale.ROOT).contains(q))
        }
    }

    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 14.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = search,
            onValueChange = { search = it },
            placeholder = { Text(if (isFa) "جستجو در نام یا آدرس…" else "Search name or host…", fontSize = 12.sp) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp)
        )

        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            countries.forEach { cc ->
                FilterChip(
                    selected = country == cc,
                    onClick = { country = cc },
                    label = { Text(if (cc == "ALL") (if (isFa) "همه کشورها" else "All") else "${CountryHelper.flag(cc)} $cc", fontSize = 11.sp) }
                )
            }
        }
        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            protos.forEach { p ->
                FilterChip(
                    selected = proto == p,
                    onClick = { proto = p },
                    label = { Text(if (p == "ALL") (if (isFa) "همه" else "All") else p.uppercase(Locale.ROOT), fontSize = 10.5.sp) }
                )
            }
        }
        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            statuses.forEach { (id, lbl) ->
                FilterChip(
                    selected = statusFilter == id,
                    onClick = { statusFilter = id },
                    label = { Text(lbl, fontSize = 10.5.sp) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = if (id == "google") GozarGreenSoft else GozarNavySoft,
                        selectedLabelColor = if (id == "google") GozarGreen else GozarNavy
                    )
                )
            }
        }

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Button(
                onClick = { onGoogleTestBatch(filtered.take(15)) },
                enabled = !isTesting && filtered.isNotEmpty(),
                modifier = Modifier.weight(1.25f).height(38.dp),
                shape = RoundedCornerShape(10.dp),
                contentPadding = PaddingValues(horizontal = 8.dp),
                colors = ButtonDefaults.buttonColors(containerColor = GozarGreen)
            ) {
                Text(if (isFa) "تست گوگل (۱۵)" else "Google (15)", fontSize = 11.sp, maxLines = 1)
            }
            OutlinedButton(
                onClick = { onPingBatch(filtered.take(30)) },
                enabled = !isTesting && filtered.isNotEmpty(),
                modifier = Modifier.weight(1f).height(38.dp),
                shape = RoundedCornerShape(10.dp),
                contentPadding = PaddingValues(horizontal = 6.dp),
                border = BorderStroke(1.dp, GozarNavy)
            ) {
                Text(if (isFa) "پینگ TCP" else "TCP (30)", fontSize = 11.sp, color = GozarNavy, maxLines = 1)
            }
            OutlinedButton(
                onClick = onDropFailed,
                modifier = Modifier.height(38.dp),
                shape = RoundedCornerShape(10.dp),
                contentPadding = PaddingValues(horizontal = 8.dp),
                border = BorderStroke(1.dp, GozarBorder)
            ) {
                Text(if (isFa) "حذف خراب" else "Drop", fontSize = 11.sp, color = GozarRed)
            }
            OutlinedButton(
                onClick = onImportClick,
                modifier = Modifier.height(38.dp),
                shape = RoundedCornerShape(10.dp),
                contentPadding = PaddingValues(horizontal = 10.dp),
                border = BorderStroke(1.dp, GozarBorder)
            ) {
                Text("+", fontSize = 14.sp, color = GozarNavy)
            }
        }

        if (testProgress.isNotBlank()) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                color = GozarGreenSoft,
                border = BorderStroke(1.dp, GozarGreen.copy(alpha = 0.25f))
            ) {
                Text(
                    text = testProgress,
                    fontSize = 11.5.sp,
                    color = GozarGreen,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                )
            }
        }

        LazyColumn(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(filtered, key = { it.id }) { s ->
                val isActive = s.id == activeId
                Surface(
                    modifier = Modifier.fillMaxWidth().clickable { onSelect(s.id) },
                    shape = RoundedCornerShape(14.dp),
                    color = if (isActive) GozarNavySoft else GozarCard,
                    border = BorderStroke(1.dp, if (isActive) GozarNavy else GozarBorder)
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                "${CountryHelper.flag(s.countryCode)} ${s.name}",
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                "${s.protocol.uppercase(Locale.ROOT)} • ${s.typeInfo} • ${s.host}:${s.port}",
                                fontSize = 10.5.sp,
                                color = GozarMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Column(horizontalAlignment = Alignment.End) {
                            Text(
                                text = when {
                                    s.status == "google" && s.latencyMs > 0 -> "G ${s.latencyMs}ms"
                                    s.status == "tcp" && s.latencyMs > 0 -> "TCP ${s.latencyMs}ms"
                                    s.latencyMs > 0 -> "${s.latencyMs}ms"
                                    s.status == "fail" -> "fail"
                                    else -> "—"
                                },
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = when {
                                    s.status == "google" && s.latencyMs > 0 -> GozarGreen
                                    s.status == "tcp" && s.latencyMs > 0 -> Color(0xFF0284C7)
                                    s.status == "fail" -> GozarRed
                                    else -> GozarMuted
                                }
                            )
                            Row {
                                IconButton(onClick = { onCopyUri(s.rawUri) }, modifier = Modifier.size(28.dp)) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy", modifier = Modifier.size(14.dp), tint = GozarMuted)
                                }
                                IconButton(onClick = { onDelete(s.id) }, modifier = Modifier.size(28.dp)) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = "Delete", modifier = Modifier.size(14.dp), tint = GozarRed)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SourcesTab(
    isFa: Boolean,
    sources: List<SubSource>,
    isFetching: Boolean,
    onToggle: (String, Boolean) -> Unit,
    onAdd: (String, String) -> Unit,
    onRemove: (String) -> Unit,
    onFetchAll: () -> Unit
) {
    var name by remember { mutableStateOf("") }
    var url by remember { mutableStateOf("") }

    Column(modifier = Modifier.fillMaxSize().padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Button(
            onClick = onFetchAll,
            enabled = !isFetching,
            modifier = Modifier.fillMaxWidth().height(44.dp),
            shape = RoundedCornerShape(12.dp),
            colors = ButtonDefaults.buttonColors(containerColor = GozarNavy)
        ) {
            Text(
                if (isFetching) (if (isFa) "در حال دریافت…" else "Fetching…")
                else (if (isFa) "بروزرسانی همه منابع فعال (${sources.count { it.enabled }})" else "Fetch All Enabled (${sources.count { it.enabled }})"),
                fontSize = 12.5.sp
            )
        }

        GozarCardBox {
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text(if (isFa) "نام منبع" else "Source name", fontSize = 11.sp) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(6.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text("https://...", fontSize = 11.sp) },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                Button(
                    onClick = {
                        if (url.startsWith("http")) {
                            onAdd(name.ifBlank { "Custom Feed" }, url.trim())
                            name = ""; url = ""
                        }
                    },
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = GozarNavy)
                ) {
                    Text(if (isFa) "افزودن" else "Add", fontSize = 12.sp)
                }
            }
        }

        LazyColumn(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(sources, key = { it.url }) { src ->
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = GozarCard,
                    border = BorderStroke(1.dp, GozarBorder)
                ) {
                    Row(modifier = Modifier.fillMaxWidth().padding(horizontal = 10.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = src.enabled, onCheckedChange = { onToggle(src.url, it) })
                        Column(modifier = Modifier.weight(1f)) {
                            Text(src.name, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(src.lastStatus, fontSize = 10.5.sp, color = GozarMuted)
                        }
                        IconButton(onClick = { onRemove(src.url) }) {
                            Icon(Icons.Rounded.DeleteOutline, contentDescription = "Remove", modifier = Modifier.size(18.dp), tint = GozarMuted)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsTab(
    isFa: Boolean,
    settings: ClientSettings,
    active: ServerEntry?,
    logs: List<String>,
    onUpdate: (ClientSettings) -> Unit,
    onCopyConfig: () -> Unit,
    onShareConfig: () -> Unit,
    onClearLogs: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        GozarCardBox {
            Text(if (isFa) "تنظیمات شبکه و مسیریابی" else "Network & Routing", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = GozarNavy)
            Spacer(Modifier.height(6.dp))
            PackSwitch(if (isFa) "بایپس شبکه محلی (LAN)" else "Bypass Local LAN", "10.*, 192.168.*, 172.16.*", settings.bypassLan) { onUpdate(settings.copy(bypassLan = it)) }
            PackSwitch(if (isFa) "دانلود آنلاین geosite-ir / geoip-ir" else "Remote geosite-ir & geoip-ir", "Off by default for fast offline start", settings.useRemoteIranRuleSets) { onUpdate(settings.copy(useRemoteIranRuleSets = it)) }
            PackSwitch(if (isFa) "Kill Switch" else "Kill Switch", "Strict tunnel protection flag", settings.killSwitch) { onUpdate(settings.copy(killSwitch = it)) }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = settings.mixedPort.toString(),
                    onValueChange = { v -> v.toIntOrNull()?.takeIf { it in 1024..65535 }?.let { onUpdate(settings.copy(mixedPort = it)) } },
                    label = { Text("Port", fontSize = 11.sp) },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                OutlinedTextField(
                    value = settings.mtu.toString(),
                    onValueChange = { v -> v.toIntOrNull()?.takeIf { it in 1200..1500 }?.let { onUpdate(settings.copy(mtu = it)) } },
                    label = { Text("MTU", fontSize = 11.sp) },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
            }
            Spacer(Modifier.height(10.dp))
            OutlinedTextField(
                value = settings.testUrl,
                onValueChange = { onUpdate(settings.copy(testUrl = it)) },
                label = { Text(if (isFa) "لینک تست واقعی سرورها" else "Real Server Test URL", fontSize = 11.sp) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(6.dp))
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(
                    "Google 204" to "https://www.google.com/generate_204",
                    "Cloudflare 204" to "https://cp.cloudflare.com/generate_204",
                    "Gstatic 204" to "https://www.gstatic.com/generate_204"
                ).forEach { (lbl, url) ->
                    FilterChip(
                        selected = settings.testUrl == url,
                        onClick = { onUpdate(settings.copy(testUrl = url)) },
                        label = { Text(lbl, fontSize = 10.5.sp) }
                    )
                }
            }
        }

        GozarCardBox {
            Text("sing-box config.json", fontWeight = FontWeight.Bold, fontSize = 14.sp, color = GozarNavy)
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onShareConfig, modifier = Modifier.weight(1f), colors = ButtonDefaults.buttonColors(containerColor = GozarNavy), shape = RoundedCornerShape(10.dp)) {
                    Text(if (isFa) "خروجی JSON" else "Share JSON", fontSize = 12.sp)
                }
                OutlinedButton(onClick = onCopyConfig, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp), border = BorderStroke(1.dp, GozarBorder)) {
                    Text(if (isFa) "کپی JSON" else "Copy JSON", fontSize = 12.sp, color = GozarNavy)
                }
            }
            if (active != null) {
                Spacer(Modifier.height(8.dp))
                Text(
                    text = ConfigBuilder.buildSingBoxConfig(active, settings, includeTun = true).take(900) + "...",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    color = GozarMuted,
                    lineHeight = 14.sp
                )
            }
        }

        GozarCardBox {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                Text(if (isFa) "لاگ تشخیصی" else "Diagnostic Logs", fontWeight = FontWeight.Bold, fontSize = 13.sp, color = GozarNavy)
                TextButton(onClick = onClearLogs) { Text(if (isFa) "پاک‌سازی" else "Clear", fontSize = 11.sp) }
            }
            logs.take(20).forEach { line ->
                Text(line, fontFamily = FontFamily.Monospace, fontSize = 10.sp, color = GozarText)
            }
        }
    }
}

@Composable
private fun ImportDialog(isFa: Boolean, onDismiss: () -> Unit, onImport: (String) -> Unit) {
    var text by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (isFa) "ورود دستی کانفیگ / Base64" else "Manual Import / Base64", fontSize = 16.sp, fontWeight = FontWeight.Bold) },
        text = {
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                placeholder = { Text("vless://, vmess://, trojan://, ss://, hy2://, tuic://, wg://", fontSize = 11.sp) },
                modifier = Modifier.fillMaxWidth().height(150.dp)
            )
        },
        confirmButton = {
            Button(onClick = { onImport(text) }, colors = ButtonDefaults.buttonColors(containerColor = GozarNavy)) {
                Text(if (isFa) "وارد کردن" else "Import")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(if (isFa) "انصراف" else "Cancel") }
        }
    )
}
