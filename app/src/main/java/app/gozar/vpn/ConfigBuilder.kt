package app.gozar.vpn

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder

object ConfigBuilder {
    private fun queryMap(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val map = mutableMapOf<String, String>()
        for (pair in rawQuery.split('&')) {
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val k = pair.substring(0, idx).lowercase()
                val v = try { URLDecoder.decode(pair.substring(idx + 1), "UTF-8") } catch (_: Exception) { pair.substring(idx + 1) }
                map[k] = v
            }
        }
        return map
    }

    private fun isIpLiteral(host: String): Boolean {
        val clean = host.trim('[', ']')
        return clean.contains(':') || Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(clean)
    }

    fun isIranOnlyDns(rawUrl: String): Boolean {
        val lower = rawUrl.trim().lowercase()
        return lower.contains("shecan.ir") ||
            lower.contains("10.202.10.") ||
            lower.contains("78.157.42.")
    }

    private fun dnsEntry(rawUrl: String, tag: String, detour: String?): JSONObject {
        val u = try {
            URI(if (rawUrl.contains("://")) rawUrl.trim() else "udp://${rawUrl.trim()}")
        } catch (_: Exception) {
            URI("https://1.1.1.1/dns-query")
        }
        val scheme = (u.scheme ?: "https").lowercase()
        val host = u.host ?: "1.1.1.1"
        val obj = JSONObject().put("tag", tag).put("server", host)
        when (scheme) {
            "https" -> {
                obj.put("type", "https")
                obj.put("server_port", if (u.port > 0) u.port else 443)
                obj.put("path", if (!u.rawPath.isNullOrBlank() && u.rawPath.length > 1) u.rawPath else "/dns-query")
            }
            "tls" -> {
                obj.put("type", "tls")
                obj.put("server_port", if (u.port > 0) u.port else 853)
            }
            else -> {
                obj.put("type", "udp")
                obj.put("server_port", if (u.port > 0) u.port else 53)
            }
        }
        if (tag != "direct-dns" && !isIpLiteral(host)) {
            obj.put("domain_resolver", "direct-dns")
        }
        if (!detour.isNullOrBlank() && detour != "direct") {
            obj.put("detour", detour)
        }
        return obj
    }

    private fun buildOutbound(s: ServerEntry): JSONObject? {
        return try {
            when (s.protocol) {
                "vmess" -> {
                    val o = JSONObject(UriParser.decodeBase64(s.rawUri.substring(8)))
                    val out = JSONObject()
                        .put("type", "vmess")
                        .put("tag", "proxy")
                        .put("server", s.host)
                        .put("server_port", s.port)
                        .put("uuid", o.optString("id", ""))
                        .put("security", o.optString("scy", "auto"))
                        .put("alter_id", o.optString("aid", "0").toIntOrNull() ?: 0)
                    if (o.optString("tls") == "tls") {
                        val tls = JSONObject()
                            .put("enabled", true)
                            .put("server_name", o.optString("sni").ifBlank { s.host })
                        val insecureFlag = o.opt("allowInsecure")
                        if (insecureFlag == true || insecureFlag == 1 || insecureFlag?.toString() == "1" || insecureFlag?.toString()?.equals("true", true) == true) {
                            tls.put("insecure", true)
                        }
                        out.put("tls", tls)
                    }
                    if (o.optString("net") == "ws") {
                        val tr = JSONObject().put("type", "ws").put("path", o.optString("path", "/").ifBlank { "/" })
                        val h = o.optString("host", "")
                        if (h.isNotBlank()) tr.put("headers", JSONObject().put("Host", h))
                        out.put("transport", tr)
                    }
                    out
                }
                "ss" -> {
                    val body = s.rawUri.substring(5).substringBefore('#').substringBefore('?')
                    val userInfo = if (body.contains('@')) {
                        val raw = body.substringBeforeLast('@')
                        if (raw.contains(':')) raw else UriParser.decodeBase64(raw)
                    } else {
                        UriParser.decodeBase64(body).substringBeforeLast('@')
                    }
                    val idx = userInfo.indexOf(':')
                    if (idx <= 0) return null
                    JSONObject()
                        .put("type", "shadowsocks")
                        .put("tag", "proxy")
                        .put("server", s.host)
                        .put("server_port", s.port)
                        .put("method", userInfo.substring(0, idx))
                        .put("password", userInfo.substring(idx + 1))
                }
                "vless" -> {
                    val u = URI(s.rawUri)
                    val q = queryMap(u.rawQuery)
                    val out = JSONObject()
                        .put("type", "vless")
                        .put("tag", "proxy")
                        .put("server", s.host)
                        .put("server_port", s.port)
                        .put("uuid", u.rawUserInfo ?: "")
                    val sec = (q["security"] ?: "").lowercase()
                    val pbk = q["pbk"] ?: ""
                    if (sec == "tls" || sec == "reality" || pbk.isNotBlank()) {
                        val tls = JSONObject()
                            .put("enabled", true)
                            .put("server_name", q["sni"] ?: q["peer"] ?: s.host)
                        if (q["insecure"] == "1" || q["allowinsecure"] == "1") {
                            tls.put("insecure", true)
                        }
                        val fp = (q["fp"] ?: "chrome").lowercase().ifBlank { "chrome" }
                        if (sec == "reality" || pbk.isNotBlank()) {
                            tls.put("utls", JSONObject().put("enabled", true).put("fingerprint", fp))
                            tls.put("reality", JSONObject().put("enabled", true).put("public_key", pbk).put("short_id", q["sid"] ?: ""))
                        } else if (q.containsKey("fp")) {
                            tls.put("utls", JSONObject().put("enabled", true).put("fingerprint", fp))
                        }
                        out.put("tls", tls)
                    }
                    when ((q["type"] ?: "tcp").lowercase()) {
                        "ws" -> {
                            val tr = JSONObject().put("type", "ws").put("path", q["path"] ?: "/")
                            q["host"]?.takeIf { it.isNotBlank() }?.let { tr.put("headers", JSONObject().put("Host", it)) }
                            out.put("transport", tr)
                        }
                        "grpc" -> {
                            out.put("transport", JSONObject().put("type", "grpc").put("service_name", q["servicename"] ?: q["path"] ?: ""))
                        }
                    }
                    if (!q["flow"].isNullOrBlank() && (q["type"] ?: "tcp") == "tcp") {
                        out.put("flow", q["flow"])
                    }
                    out
                }
                "trojan" -> {
                    val u = URI(s.rawUri)
                    val q = queryMap(u.rawQuery)
                    val tls = JSONObject()
                        .put("enabled", true)
                        .put("server_name", q["sni"] ?: q["peer"] ?: s.host)
                    if (q["insecure"] == "1" || q["allowinsecure"] == "1") {
                        tls.put("insecure", true)
                    }
                    val out = JSONObject()
                        .put("type", "trojan")
                        .put("tag", "proxy")
                        .put("server", s.host)
                        .put("server_port", s.port)
                        .put("password", u.rawUserInfo ?: "")
                        .put("tls", tls)
                    when ((q["type"] ?: "tcp").lowercase()) {
                        "ws" -> {
                            val tr = JSONObject().put("type", "ws").put("path", q["path"] ?: "/")
                            q["host"]?.takeIf { it.isNotBlank() }?.let { tr.put("headers", JSONObject().put("Host", it)) }
                            out.put("transport", tr)
                        }
                        "grpc" -> {
                            out.put("transport", JSONObject().put("type", "grpc").put("service_name", q["servicename"] ?: q["path"] ?: ""))
                        }
                    }
                    out
                }
                "hy2" -> {
                    val u = URI("hysteria2://" + s.rawUri.substringAfter("://"))
                    val q = queryMap(u.rawQuery)
                    val out = JSONObject()
                        .put("type", "hysteria2")
                        .put("tag", "proxy")
                        .put("server", s.host)
                        .put("server_port", s.port)
                        .put("password", u.rawUserInfo ?: "")
                        .put("tls", JSONObject().put("enabled", true).put("server_name", q["sni"] ?: s.host).put("insecure", q["insecure"] == "1"))
                    val obfs = q["obfs"]
                    val obfsPass = q["obfs-password"]
                    if (!obfs.isNullOrBlank() && !obfsPass.isNullOrBlank()) {
                        out.put("obfs", JSONObject().put("type", obfs).put("password", obfsPass))
                    }
                    out
                }
                "tuic" -> {
                    val u = URI(s.rawUri)
                    val q = queryMap(u.rawQuery)
                    val info = u.rawUserInfo ?: ""
                    val uuid = info.substringBefore(':')
                    val pass = if (info.contains(':')) info.substringAfter(':') else ""
                    val tls = JSONObject()
                        .put("enabled", true)
                        .put("server_name", q["sni"] ?: s.host)
                    if (q["insecure"] == "1" || q["allowinsecure"] == "1") {
                        tls.put("insecure", true)
                    }
                    JSONObject()
                        .put("type", "tuic")
                        .put("tag", "proxy")
                        .put("server", s.host)
                        .put("server_port", s.port)
                        .put("uuid", uuid)
                        .put("password", pass)
                        .put("congestion_control", q["congestion_control"] ?: "bbr")
                        .put("tls", tls)
                }
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun buildWireGuardEndpoint(s: ServerEntry): JSONObject? {
        return try {
            val u = URI("wireguard://" + s.rawUri.substringAfter("://"))
            val q = queryMap(u.rawQuery)
            val privKey = (u.rawUserInfo ?: "").let { if (it.isNotBlank()) URLDecoder.decode(it, "UTF-8") else "" }
            val pubKey = q["publickey"] ?: q["peer_public_key"] ?: q["pubkey"] ?: return null
            if (privKey.isBlank()) return null
            val addrList = (q["address"] ?: "172.16.0.2/32")
                .split(',')
                .map { it.trim() }
                .filter { it.isNotBlank() }
            val peer = JSONObject()
                .put("address", s.host)
                .put("port", s.port)
                .put("public_key", pubKey)
                .put("allowed_ips", JSONArray().put("0.0.0.0/0").put("::/0"))
            val psk = q["presharedkey"] ?: q["psk"]
            if (!psk.isNullOrBlank()) peer.put("pre_shared_key", psk)
            val reserved = q["reserved"]?.split(',')?.mapNotNull { it.trim().toIntOrNull() }
            if (reserved != null && reserved.size == 3) {
                peer.put("reserved", JSONArray(reserved))
            }
            JSONObject()
                .put("type", "wireguard")
                .put("tag", "proxy")
                .put("address", JSONArray(addrList))
                .put("private_key", privKey)
                .put("peers", JSONArray().put(peer))
        } catch (_: Exception) {
            null
        }
    }

    fun isSupportedNode(active: ServerEntry): Boolean {
        return if (active.protocol == "wireguard") {
            buildWireGuardEndpoint(active) != null
        } else {
            buildOutbound(active) != null
        }
    }

    fun buildProbeConfig(entries: List<Pair<ServerEntry, Int>>): Pair<String, List<Pair<ServerEntry, Int>>>? {
        val inbounds = JSONArray()
        val outbounds = JSONArray()
        val endpoints = JSONArray()
        val rules = JSONArray()
        val accepted = mutableListOf<Pair<ServerEntry, Int>>()

        for ((server, port) in entries) {
            val idx = accepted.size
            val inTag = "in-$idx"
            val outTag = "out-$idx"

            if (server.protocol == "wireguard") {
                val ep = buildWireGuardEndpoint(server) ?: continue
                ep.put("tag", outTag)
                endpoints.put(ep)
            } else {
                val out = buildOutbound(server) ?: continue
                out.put("tag", outTag)
                outbounds.put(out)
            }

            inbounds.put(
                JSONObject()
                    .put("type", "mixed")
                    .put("tag", inTag)
                    .put("listen", "127.0.0.1")
                    .put("listen_port", port)
            )
            rules.put(
                JSONObject()
                    .put("inbound", JSONArray().put(inTag))
                    .put("outbound", outTag)
            )
            accepted.add(server to port)
        }

        if (accepted.isEmpty()) return null

        outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))

        val root = JSONObject()
            .put("log", JSONObject().put("level", "error").put("timestamp", false))
            .put(
                "dns",
                JSONObject()
                    .put("servers", JSONArray().put(JSONObject().put("tag", "direct-dns").put("type", "local")))
                    .put("final", "direct-dns")
                    .put("strategy", "ipv4_only")
                    .put("independent_cache", true)
            )
            .put("inbounds", inbounds)
            .put("outbounds", outbounds)
            .put(
                "route",
                JSONObject()
                    .put("rules", rules)
                    .put("final", "direct")
                    .put("default_domain_resolver", "direct-dns")
            )

        if (endpoints.length() > 0) {
            root.put("endpoints", endpoints)
        }

        return root.toString() to accepted
    }

    fun buildSingBoxConfig(active: ServerEntry, st: ClientSettings, includeTun: Boolean = true): String {
        val isAntiOnly = st.routingMode == "anti-sanction"
        val isRuleBased = st.routingMode == "rule" || isAntiOnly
        val useIran = isRuleBased && st.bypassIran
        val useRemote = useIran && st.useRemoteIranRuleSets

        val proxyDomains = linkedSetOf<String>()
        if (st.packAi) proxyDomains.addAll(AntiSanctionData.aiDomains)
        if (st.packDev) proxyDomains.addAll(AntiSanctionData.devDomains)
        if (st.packGaming) proxyDomains.addAll(AntiSanctionData.gamingDomains)
        if (st.packStreaming) proxyDomains.addAll(AntiSanctionData.streamingDomains)
        if (isRuleBased) proxyDomains.addAll(AntiSanctionData.telegramDomains)
        proxyDomains.addAll(AntiSanctionData.splitDomains(st.customProxyDomains))

        val directDomains = linkedSetOf<String>()
        if (useIran) directDomains.addAll(AntiSanctionData.iranDomains)
        directDomains.addAll(AntiSanctionData.splitDomains(st.customDirectDomains))

        val iranDnsSelected = isIranOnlyDns(st.dnsPreset)
        val effectiveRemoteDnsUrl = if (iranDnsSelected && !isAntiOnly && st.routingMode != "direct") {
            "https://1.1.1.1/dns-query"
        } else {
            st.dnsPreset
        }
        val remoteDnsDetour = if (iranDnsSelected && (isAntiOnly || st.routingMode == "direct")) {
            null
        } else {
            "proxy"
        }

        val dnsServers = JSONArray()
            .put(dnsEntry(effectiveRemoteDnsUrl, "remote-dns", remoteDnsDetour))
            .put(JSONObject().put("tag", "direct-dns").put("type", "local"))

        val dnsRules = JSONArray()
        if (isRuleBased) {
            if (directDomains.isNotEmpty()) {
                dnsRules.put(JSONObject().put("domain_suffix", JSONArray(directDomains.toList())).put("server", "direct-dns"))
            }
            if (useRemote) {
                dnsRules.put(JSONObject().put("rule_set", JSONArray().put("geosite-ir")).put("server", "direct-dns"))
            }
            if (isAntiOnly && proxyDomains.isNotEmpty()) {
                dnsRules.put(JSONObject().put("domain_suffix", JSONArray(proxyDomains.toList())).put("server", "remote-dns"))
            }
        }

        val routeRules = JSONArray()
            .put(JSONObject().put("action", "sniff"))
            .put(JSONObject().put("protocol", "dns").put("action", "hijack-dns"))
        if (st.bypassLan) {
            routeRules.put(JSONObject().put("ip_is_private", true).put("outbound", "direct"))
        }
        if (st.routingMode != "direct") {
            routeRules.put(JSONObject().put("ip_cidr", JSONArray(AntiSanctionData.telegramCidrs)).put("outbound", "proxy"))
        }
        if (isRuleBased) {
            if (directDomains.isNotEmpty()) {
                routeRules.put(JSONObject().put("domain_suffix", JSONArray(directDomains.toList())).put("outbound", "direct"))
            }
            if (useRemote) {
                routeRules.put(JSONObject().put("rule_set", JSONArray().put("geosite-ir").put("geoip-ir")).put("outbound", "direct"))
            }
            if (proxyDomains.isNotEmpty()) {
                routeRules.put(JSONObject().put("domain_suffix", JSONArray(proxyDomains.toList())).put("outbound", "proxy"))
            }
        }

        val route = JSONObject()
            .put("rules", routeRules)
            .put("final", if (st.routingMode == "direct" || isAntiOnly) "direct" else "proxy")
            .put("auto_detect_interface", true)
            .put("default_domain_resolver", "direct-dns")

        if (useRemote) {
            route.put(
                "rule_set",
                JSONArray()
                    .put(JSONObject().put("tag", "geosite-ir").put("type", "remote").put("format", "binary").put("url", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-ir.srs").put("download_detour", "proxy"))
                    .put(JSONObject().put("tag", "geoip-ir").put("type", "remote").put("format", "binary").put("url", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs").put("download_detour", "proxy"))
            )
        }

        val inbounds = JSONArray()
        if (includeTun) {
            inbounds.put(
                JSONObject()
                    .put("type", "tun")
                    .put("tag", "tun-in")
                    .put("address", JSONArray().put("172.19.0.1/30"))
                    .put("mtu", st.mtu.coerceIn(1200, 1500))
                    .put("auto_route", true)
                    .put("strict_route", st.killSwitch)
                    .put("stack", "gvisor")
            )
        }
        inbounds.put(
            JSONObject()
                .put("type", "mixed")
                .put("tag", "mixed-in")
                .put("listen", "127.0.0.1")
                .put("listen_port", st.mixedPort)
        )

        val wgEndpoint = if (active.protocol == "wireguard") buildWireGuardEndpoint(active) else null
        val outbounds = JSONArray()
        if (wgEndpoint == null) {
            val outbound = buildOutbound(active) ?: JSONObject().put("type", "direct").put("tag", "proxy")
            outbounds.put(outbound)
        }
        outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))

        val root = JSONObject()
            .put("log", JSONObject().put("level", "info").put("timestamp", false))
            .put(
                "dns",
                JSONObject()
                    .put("servers", dnsServers)
                    .put("rules", dnsRules)
                    .put("final", if (st.routingMode == "direct" || isAntiOnly) "direct-dns" else "remote-dns")
                    .put("strategy", "ipv4_only")
                    .put("independent_cache", true)
            )
            .put("inbounds", inbounds)
            .put("outbounds", outbounds)
            .put("route", route)

        if (wgEndpoint != null) {
            root.put("endpoints", JSONArray().put(wgEndpoint))
        }

        return root.toString(2)
    }
}
