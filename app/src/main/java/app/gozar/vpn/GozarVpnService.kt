package app.gozar.vpn

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import io.nekohasekai.libbox.BoxService
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface as JavaNetworkInterface
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.UnknownHostException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import io.nekohasekai.libbox.Notification as LibboxNotification
import io.nekohasekai.libbox.NetworkInterface as LibboxNetworkInterface

enum class VpnStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    ERROR
}

object VpnState {
    private val _status = MutableStateFlow(VpnStatus.DISCONNECTED)
    val status: StateFlow<VpnStatus> = _status.asStateFlow()

    private val _activeName = MutableStateFlow("")
    val activeName: StateFlow<String> = _activeName.asStateFlow()

    private val _errorMessage = MutableStateFlow("")
    val errorMessage: StateFlow<String> = _errorMessage.asStateFlow()

    private val _connectedSince = MutableStateFlow(0L)
    val connectedSince: StateFlow<Long> = _connectedSince.asStateFlow()

    private val _coreVersion = MutableStateFlow("sing-box v1.12.12")
    val coreVersion: StateFlow<String> = _coreVersion.asStateFlow()

    private val _logs = MutableStateFlow(listOf("Gozar v5 Android ready (built-in sing-box core)."))
    val logs: StateFlow<List<String>> = _logs.asStateFlow()

    fun setStatus(next: VpnStatus, serverName: String = _activeName.value, error: String = "") {
        _status.value = next
        _activeName.value = serverName
        _errorMessage.value = error
        _connectedSince.value = if (next == VpnStatus.CONNECTED) System.currentTimeMillis() else 0L
    }

    fun setCoreVersion(v: String) {
        if (v.isNotBlank()) _coreVersion.value = "sing-box $v"
    }

    fun log(msg: String) {
        val clean = msg.trim()
        if (clean.isEmpty()) return
        val ts = SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(Date())
        _logs.value = (listOf("[$ts] $clean") + _logs.value).take(100)
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }
}

private class StringListIterator(private val items: List<String>) : StringIterator {
    private var idx = 0
    override fun len(): Int = items.size
    override fun hasNext(): Boolean = idx < items.size
    override fun next(): String = if (idx < items.size) items[idx++] else ""
}

private class LibboxNetIfIterator(private val items: List<LibboxNetworkInterface>) : NetworkInterfaceIterator {
    private var idx = 0
    override fun hasNext(): Boolean = idx < items.size
    override fun next(): LibboxNetworkInterface = items[idx++]
}

private fun createAndroidLocalDns(): LocalDNSTransport = object : LocalDNSTransport {
    override fun raw(): Boolean = false

    override fun lookup(ctx: ExchangeContext, network: String, domain: String) {
        try {
            val host = domain.trim().trimEnd('.')
            if (host.isEmpty()) {
                ctx.errorCode(3)
                return
            }
            val all = InetAddress.getAllByName(host)
            val filtered = when (network) {
                "ip4" -> all.filterIsInstance<Inet4Address>()
                "ip6" -> all.filterIsInstance<Inet6Address>()
                else -> all.toList()
            }.mapNotNull { it.hostAddress }.filter { it.isNotBlank() }

            if (filtered.isEmpty()) {
                ctx.errorCode(3)
            } else {
                ctx.success(filtered.joinToString("\n"))
            }
        } catch (_: UnknownHostException) {
            ctx.errorCode(3)
        } catch (_: Exception) {
            ctx.errorCode(2)
        }
    }

    override fun exchange(ctx: ExchangeContext, message: ByteArray) {
        ctx.errorCode(2)
    }
}

private fun collectSystemInterfaces(): NetworkInterfaceIterator {
    val result = mutableListOf<LibboxNetworkInterface>()
    try {
        val en = JavaNetworkInterface.getNetworkInterfaces()
        while (en != null && en.hasMoreElements()) {
            val nif = en.nextElement()
            if (nif.isLoopback) continue
            val addrs = nif.interfaceAddresses.mapNotNull { ia ->
                val host = ia.address.hostAddress?.substringBefore('%') ?: return@mapNotNull null
                "$host/${ia.networkPrefixLength}"
            }
            var flags = 0
            if (nif.isUp) flags = flags or 1
            if (nif.isLoopback) flags = flags or 4
            if (nif.isPointToPoint) flags = flags or 8
            if (nif.supportsMulticast()) flags = flags or 16

            val lower = nif.name.lowercase(Locale.ROOT)
            val ifType = when {
                lower.startsWith("wlan") || lower.startsWith("wifi") -> Libbox.InterfaceTypeWIFI
                lower.startsWith("rmnet") || lower.startsWith("ccmni") || lower.startsWith("pdp") -> Libbox.InterfaceTypeCellular
                lower.startsWith("eth") -> Libbox.InterfaceTypeEthernet
                else -> Libbox.InterfaceTypeOther
            }

            result.add(
                LibboxNetworkInterface().apply {
                    setIndex(nif.index)
                    setMTU(if (nif.mtu > 0) nif.mtu else 1500)
                    setName(nif.name)
                    setAddresses(StringListIterator(addrs))
                    setFlags(flags)
                    setType(ifType)
                    setDNSServer(StringListIterator(emptyList()))
                    setMetered(false)
                }
            )
        }
    } catch (_: Exception) {}
    return LibboxNetIfIterator(result)
}

private class HeadlessProbePlatform : PlatformInterface {
    private val dns = createAndroidLocalDns()
    override fun localDNSTransport(): LocalDNSTransport = dns
    override fun usePlatformAutoDetectInterfaceControl(): Boolean = false
    override fun autoDetectInterfaceControl(fd: Int) {}
    override fun openTun(options: TunOptions): Int = throw UnsupportedOperationException("Probe has no TUN")
    override fun writeLog(message: String) {}
    override fun useProcFS(): Boolean = false
    override fun findConnectionOwner(ipProtocol: Int, sourceAddress: String, sourcePort: Int, destinationAddress: String, destinationPort: Int): Int = -1
    override fun packageNameByUid(uid: Int): String = ""
    override fun uidByPackageName(packageName: String): Int = -1
    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {}
    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {}
    override fun getInterfaces(): NetworkInterfaceIterator = collectSystemInterfaces()
    override fun underNetworkExtension(): Boolean = false
    override fun includeAllNetworks(): Boolean = false
    override fun readWIFIState(): WIFIState? = null
    override fun systemCertificates(): StringIterator = StringListIterator(emptyList())
    override fun clearDNSCache() {}
    override fun sendNotification(notification: LibboxNotification) {}
}

object RealUrlTester {
    const val DEFAULT_TEST_URL = "https://www.google.com/generate_204"

    private fun allocateFreePorts(count: Int): List<Int> {
        val sockets = mutableListOf<ServerSocket>()
        val ports = mutableListOf<Int>()
        try {
            repeat(count) {
                val s = ServerSocket(0)
                sockets.add(s)
                ports.add(s.localPort)
            }
        } finally {
            sockets.forEach { try { it.close() } catch (_: Exception) {} }
        }
        return ports
    }

    private fun httpProbeThroughPort(port: Int, targetUrl: String, timeoutMs: Int): Int {
        val start = System.currentTimeMillis()
        var conn: HttpURLConnection? = null
        return try {
            val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port))
            conn = (URL(targetUrl).openConnection(proxy) as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = false
                useCaches = false
                setRequestProperty("Connection", "close")
                setRequestProperty("User-Agent", "Mozilla/5.0")
            }
            val code = conn.responseCode
            if (code in 200..399) {
                (System.currentTimeMillis() - start).toInt().coerceAtLeast(1)
            } else {
                -1
            }
        } catch (_: Exception) {
            -1
        } finally {
            try { conn?.disconnect() } catch (_: Exception) {}
        }
    }

    private fun isTcpProtocol(protocol: String): Boolean {
        return protocol == "vless" || protocol == "vmess" || protocol == "trojan" || protocol == "ss"
    }

    private fun quickTcpCheck(host: String, port: Int, timeoutMs: Int = 1000): Boolean {
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(host, port), timeoutMs)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    fun probeSingle(context: Context, server: ServerEntry, targetUrl: String, timeoutMs: Int = 3500): Int {
        val port = allocateFreePorts(1).firstOrNull() ?: return -1
        val built = ConfigBuilder.buildProbeConfig(listOf(server to port)) ?: return -1
        var service: BoxService? = null
        return try {
            GozarVpnService.ensureLibboxSetup(context)
            service = Libbox.newService(built.first, HeadlessProbePlatform())
            service.start()
            Thread.sleep(60)
            httpProbeThroughPort(port, targetUrl, timeoutMs)
        } catch (_: Throwable) {
            -1
        } finally {
            try { service?.close() } catch (_: Throwable) {}
        }
    }

    fun probeBatch(
        context: Context,
        servers: List<ServerEntry>,
        rawUrl: String,
        timeoutMs: Int = 3800,
        onProgress: (done: Int, total: Int, okCount: Int) -> Unit
    ): Map<String, Int> {
        val targetUrl = rawUrl.trim().let {
            if (it.startsWith("https://", true) || it.startsWith("http://", true)) it else DEFAULT_TEST_URL
        }
        val results = ConcurrentHashMap<String, Int>()
        if (servers.isEmpty()) return results

        val total = servers.size
        val done = AtomicInteger(0)
        val ok = AtomicInteger(0)

        try {
            GozarVpnService.ensureLibboxSetup(context)
        } catch (t: Throwable) {
            VpnState.log("Probe core init failed: ${t.message ?: t.javaClass.simpleName}")
            servers.forEach { results[it.id] = -1 }
            return results
        }

        // Fast parallel TCP pre-filter for TCP protocols so dead IPs never waste core probe slots
        val candidates = ConcurrentHashMap.newKeySet<String>()
        val prePool = Executors.newFixedThreadPool(minOf(12, servers.size.coerceAtLeast(1)))
        val tcpSkipped = AtomicInteger(0)
        try {
            for (s in servers) {
                if (!isTcpProtocol(s.protocol)) {
                    candidates.add(s.id)
                    continue
                }
                prePool.execute {
                    if (quickTcpCheck(s.host, s.port, 1000)) {
                        candidates.add(s.id)
                    } else {
                        results[s.id] = -1
                        tcpSkipped.incrementAndGet()
                        onProgress(done.incrementAndGet(), total, ok.get())
                    }
                }
            }
            prePool.shutdown()
            prePool.awaitTermination(8000L, TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
            prePool.shutdownNow()
        }

        val skippedCount = tcpSkipped.get()
        if (skippedCount > 0) {
            VpnState.log("Pre-filter skipped $skippedCount unreachable TCP server(s).")
        }

        val aliveCandidates = servers.filter { candidates.contains(it.id) }
        if (aliveCandidates.isEmpty()) return results

        val ports = allocateFreePorts(aliveCandidates.size)
        val paired = aliveCandidates.zip(ports)
        val built = ConfigBuilder.buildProbeConfig(paired)
        if (built == null) {
            aliveCandidates.forEach {
                results[it.id] = -1
                onProgress(done.incrementAndGet(), total, ok.get())
            }
            return results
        }

        // Mark unsupported servers immediately
        val acceptedIds = built.second.map { it.first.id }.toSet()
        for (s in aliveCandidates) {
            if (s.id !in acceptedIds) {
                results[s.id] = -1
                onProgress(done.incrementAndGet(), total, ok.get())
            }
        }

        var batchService: BoxService? = null
        val batchStarted = try {
            val svc = Libbox.newService(built.first, HeadlessProbePlatform())
            batchService = svc
            svc.start()
            Thread.sleep(60)
            true
        } catch (t: Throwable) {
            VpnState.log("Batch probe fallback to parallel single mode: ${t.message ?: t.javaClass.simpleName}")
            try { batchService?.close() } catch (_: Throwable) {}
            batchService = null
            false
        }

        if (batchStarted) {
            val pool = Executors.newFixedThreadPool(minOf(10, built.second.size.coerceAtLeast(1)))
            try {
                for ((server, port) in built.second) {
                    pool.execute {
                        val ms = httpProbeThroughPort(port, targetUrl, timeoutMs)
                        results[server.id] = ms
                        val curOk = if (ms > 0) ok.incrementAndGet() else ok.get()
                        onProgress(done.incrementAndGet(), total, curOk)
                    }
                }
                pool.shutdown()
                pool.awaitTermination((timeoutMs.toLong() * 2L + 6000L), TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                pool.shutdownNow()
            } finally {
                try { batchService?.close() } catch (_: Throwable) {}
            }
        } else {
            // Parallel fallback so a single malformed server never stalls the batch
            val fallbackTimeout = timeoutMs.coerceAtMost(3500)
            val fbPool = Executors.newFixedThreadPool(minOf(5, built.second.size.coerceAtLeast(1)))
            try {
                for ((server, _) in built.second) {
                    fbPool.execute {
                        val ms = probeSingle(context, server, targetUrl, fallbackTimeout)
                        results[server.id] = ms
                        val curOk = if (ms > 0) ok.incrementAndGet() else ok.get()
                        onProgress(done.incrementAndGet(), total, curOk)
                    }
                }
                fbPool.shutdown()
                fbPool.awaitTermination((fallbackTimeout.toLong() * 4L + 10000L), TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                fbPool.shutdownNow()
            }
        }

        return results
    }
}

class GozarVpnService : VpnService(), PlatformInterface {
    companion object {
        const val ACTION_START = "app.gozar.vpn.action.START"
        const val ACTION_STOP = "app.gozar.vpn.action.STOP"
        const val EXTRA_SERVER_NAME = "server_name"
        const val CHANNEL_ID = "gozar_vpn_channel"
        const val NOTIF_ID = 1042
        const val CONFIG_FILE_NAME = "active-config.json"

        @Volatile
        private var libboxReady = false

        @Synchronized
        fun ensureLibboxSetup(context: Context) {
            if (libboxReady) return
            val appCtx = context.applicationContext
            val workDir = File(appCtx.filesDir, "sing-box").apply { mkdirs() }
            val tmpDir = File(appCtx.cacheDir, "sing-box-tmp").apply { mkdirs() }
            val setup = SetupOptions().apply {
                setBasePath(appCtx.filesDir.absolutePath)
                setWorkingPath(workDir.absolutePath)
                setTempPath(tmpDir.absolutePath)
                setFixAndroidStack(true)
            }
            Libbox.setup(setup)
            libboxReady = true
            try {
                VpnState.setCoreVersion(Libbox.version())
            } catch (_: Throwable) {}
        }
    }

    private val worker = Executors.newSingleThreadExecutor()
    private var boxService: BoxService? = null
    private var tunFd: ParcelFileDescriptor? = null
    private var defaultCallback: ConnectivityManager.NetworkCallback? = null
    private var currentServerName: String = ""

    private val localDns = createAndroidLocalDns()

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel("Stopped by user.")
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val serverName = intent.getStringExtra(EXTRA_SERVER_NAME) ?: "Gozar Proxy"
                currentServerName = serverName
                startForegroundCompat(serverName, connecting = true)
                VpnState.setStatus(VpnStatus.CONNECTING, serverName, "")
                worker.execute { startTunnel(serverName) }
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        stopTunnel("VPN permission revoked by system.")
        super.onRevoke()
    }

    override fun onDestroy() {
        cleanupCore()
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun startTunnel(serverName: String) {
        cleanupCore()
        try {
            val configFile = File(filesDir, CONFIG_FILE_NAME)
            if (!configFile.exists()) {
                throw IllegalStateException("active-config.json not found.")
            }
            val configJson = configFile.readText(Charsets.UTF_8)
            if (configJson.isBlank()) {
                throw IllegalStateException("Generated config.json is empty.")
            }

            ensureLibboxSetup(this)

            try {
                val root = org.json.JSONObject(configJson)
                val routeFinal = root.optJSONObject("route")?.optString("final", "?") ?: "?"
                val dnsObj = root.optJSONObject("dns")
                val remoteDns = dnsObj?.optJSONArray("servers")?.optJSONObject(0)
                val dnsDesc = remoteDns?.let { "${it.optString("type")}:${it.optString("server")}" } ?: "local"
                val tunStack = root.optJSONArray("inbounds")?.optJSONObject(0)?.optString("stack", "gvisor") ?: "gvisor"
                VpnState.log("Tunnel route=$routeFinal | stack=$tunStack | dns=$dnsDesc (ipv4_only)")
            } catch (_: Exception) {}

            VpnState.log("Starting embedded sing-box core for $serverName...")
            val service = Libbox.newService(configJson, this)
            boxService = service
            service.start()

            VpnState.setStatus(VpnStatus.CONNECTED, serverName, "")
            VpnState.log("VPN connected: $serverName")
            startForegroundCompat(serverName, connecting = false)
        } catch (t: Throwable) {
            val msg = (t.message ?: t.javaClass.simpleName).take(220)
            VpnState.log("ERROR: $msg")
            VpnState.setStatus(VpnStatus.ERROR, serverName, msg)
            cleanupCore()
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun stopTunnel(reason: String) {
        worker.execute {
            cleanupCore()
            VpnState.log(reason)
            if (VpnState.status.value != VpnStatus.ERROR) {
                VpnState.setStatus(VpnStatus.DISCONNECTED, currentServerName, "")
            }
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun cleanupCore() {
        try {
            boxService?.close()
        } catch (_: Throwable) {}
        boxService = null

        try {
            tunFd?.close()
        } catch (_: Throwable) {}
        tunFd = null

        val cb = defaultCallback
        if (cb != null) {
            try {
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                cm.unregisterNetworkCallback(cb)
            } catch (_: Exception) {}
            defaultCallback = null
        }
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Gozar VPN Service",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Active VPN tunnel status"
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun startForegroundCompat(serverName: String, connecting: Boolean) {
        val openIntent = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, GozarVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val statusText = if (connecting) "Connecting to $serverName..." else "Connected • $serverName"
        val notif = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_gozar)
            .setContentTitle("Gozar VPN")
            .setContentText(statusText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(0, "Disconnect", stopIntent)
            .build()

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun stopForegroundCompat() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } else {
                @Suppress("DEPRECATION")
                stopForeground(true)
            }
        } catch (_: Exception) {}
    }

    // ---- Libbox PlatformInterface (sing-box v1.12.12) ----

    override fun localDNSTransport(): LocalDNSTransport = localDns

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        protect(fd)
    }

    override fun openTun(options: TunOptions): Int {
        if (VpnService.prepare(this) != null) {
            throw IllegalStateException("Android VPN permission not granted.")
        }

        val builder = Builder()
            .setSession("Gozar VPN")
            .setMtu(if (options.getMTU() > 0) options.getMTU() else 1400)

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {}

        val v4Addrs = options.getInet4Address()
        while (v4Addrs != null && v4Addrs.hasNext()) {
            val p = v4Addrs.next()
            builder.addAddress(p.address(), p.prefix())
        }
        val v6Addrs = options.getInet6Address()
        while (v6Addrs != null && v6Addrs.hasNext()) {
            val p = v6Addrs.next()
            builder.addAddress(p.address(), p.prefix())
        }

        val dnsAddr = try {
            options.getDNSServerAddress()?.getValue()
        } catch (_: Exception) {
            null
        }
        if (!dnsAddr.isNullOrBlank()) {
            builder.addDnsServer(dnsAddr)
        } else {
            builder.addDnsServer("172.19.0.2")
        }

        if (options.getAutoRoute()) {
            val v4Routes = options.getInet4RouteAddress()
            if (v4Routes != null && v4Routes.hasNext()) {
                while (v4Routes.hasNext()) {
                    val p = v4Routes.next()
                    builder.addRoute(p.address(), p.prefix())
                }
            } else {
                builder.addRoute("0.0.0.0", 0)
            }
            val v6Routes = options.getInet6RouteAddress()
            if (v6Routes != null && v6Routes.hasNext()) {
                while (v6Routes.hasNext()) {
                    val p = v6Routes.next()
                    builder.addRoute(p.address(), p.prefix())
                }
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val pfd = builder.establish() ?: throw IllegalStateException("Failed to establish Android VPN tunnel.")
        tunFd = pfd
        return pfd.fd
    }

    override fun writeLog(message: String) {
        VpnState.log(message)
    }

    override fun useProcFS(): Boolean = false

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int
    ): Int {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            return try {
                val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
                cm.getConnectionOwnerUid(
                    ipProtocol,
                    InetSocketAddress(sourceAddress, sourcePort),
                    InetSocketAddress(destinationAddress, destinationPort)
                )
            } catch (_: Exception) {
                -1
            }
        }
        return -1
    }

    override fun packageNameByUid(uid: Int): String {
        return try {
            packageManager.getPackagesForUid(uid)?.firstOrNull() ?: ""
        } catch (_: Exception) {
            ""
        }
    }

    override fun uidByPackageName(packageName: String): Int {
        return try {
            packageManager.getApplicationInfo(packageName, 0).uid
        } catch (_: Exception) {
            -1
        }
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

        fun bindUnderlying(network: Network?) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
                try {
                    setUnderlyingNetworks(if (network != null) arrayOf(network) else null)
                } catch (_: Exception) {}
            }
        }

        fun notifyFrom(network: Network?, lp: LinkProperties?) {
            val name = lp?.interfaceName ?: return
            val idx = try {
                JavaNetworkInterface.getByName(name)?.index ?: 0
            } catch (_: Exception) {
                0
            }
            val caps = if (network != null) cm.getNetworkCapabilities(network) else null
            val isExpensive = caps != null && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            bindUnderlying(network)
            listener.updateDefaultInterface(name, idx, isExpensive, false)
        }

        // Seed immediately with current physical (non-VPN) network
        try {
            @Suppress("DEPRECATION")
            val active = cm.allNetworks.firstOrNull { net ->
                val c = cm.getNetworkCapabilities(net)
                c != null &&
                    c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            }
            if (active != null) {
                notifyFrom(active, cm.getLinkProperties(active))
            }
        } catch (_: Exception) {}

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                try {
                    notifyFrom(network, cm.getLinkProperties(network))
                } catch (_: Exception) {}
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                try {
                    notifyFrom(network, linkProperties)
                } catch (_: Exception) {}
            }

            override fun onLost(network: Network) {
                try {
                    bindUnderlying(null)
                    listener.updateDefaultInterface("", -1, false, false)
                } catch (_: Exception) {}
            }
        }
        defaultCallback = cb
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            cm.registerNetworkCallback(req, cb)
        } catch (_: Exception) {}
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        val cb = defaultCallback ?: return
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.unregisterNetworkCallback(cb)
        } catch (_: Exception) {}
        defaultCallback = null
    }

    override fun getInterfaces(): NetworkInterfaceIterator = collectSystemInterfaces()

    override fun underNetworkExtension(): Boolean = false

    override fun includeAllNetworks(): Boolean = false

    override fun readWIFIState(): WIFIState? = null

    override fun systemCertificates(): StringIterator = StringListIterator(emptyList())

    override fun clearDNSCache() {}

    override fun sendNotification(notification: LibboxNotification) {}
}
