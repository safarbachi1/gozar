package app.gozar.vpn

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.util.Locale

data class ServerEntry(
    val id: String,
    val name: String,
    val protocol: String,
    val typeInfo: String,
    val host: String,
    val port: Int,
    val countryCode: String,
    val rawUri: String,
    val source: String = "manual",
    val latencyMs: Int = -1,
    val status: String = "untested"
)

data class SubSource(
    val name: String,
    val url: String,
    val enabled: Boolean = true,
    val defaultCountry: String = "",
    val lastStatus: String = "Not fetched"
)

data class DnsOption(
    val url: String,
    val labelEn: String,
    val labelFa: String
)

data class EndpointResult(
    val name: String,
    val url: String,
    val ok: Boolean = false,
    val statusText: String = "Pending",
    val latencyMs: Int = -1
)

data class ClientSettings(
    val language: String = "fa",
    val routingMode: String = "rule",
    val dnsPreset: String = "https://1.1.1.1/dns-query",
    val mixedPort: Int = 10808,
    val mtu: Int = 1400,
    val bypassIran: Boolean = true,
    val useRemoteIranRuleSets: Boolean = false,
    val bypassLan: Boolean = true,
    val killSwitch: Boolean = false,
    val packAi: Boolean = true,
    val packDev: Boolean = true,
    val packGaming: Boolean = true,
    val packStreaming: Boolean = false,
    val customProxyDomains: String = "",
    val customDirectDomains: String = "",
    val activeServerId: String = "",
    val testUrl: String = "https://www.google.com/generate_204"
)

object AntiSanctionData {
    val dnsOptions = listOf(
        DnsOption("https://1.1.1.1/dns-query", "Cloudflare DoH", "Cloudflare DoH"),
        DnsOption("https://8.8.8.8/dns-query", "Google DoH", "Google DoH"),
        DnsOption("tls://dns.quad9.net", "Quad9 DoT", "Quad9 DoT"),
        DnsOption("https://free.shecan.ir/dns-query", "Shecan (Anti-Sanction)", "Shecan (ضدتحریم)"),
        DnsOption("udp://78.157.42.100", "Electro (Gaming Anti-Sanction)", "Electro (ضدتحریم بازی)"),
        DnsOption("udp://10.202.10.202", "403.online (Anti-Sanction)", "403.online (ضدتحریم)"),
        DnsOption("udp://10.202.10.10", "Radar Game (Gaming Anti-Sanction)", "Radar Game (ضدتحریم بازی)")
    )

    val aiDomains = listOf("openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "claude.ai", "anthropic.com", "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "ai.google.dev", "notebooklm.google.com", "jules.google", "antigravity.google", "deepmind.google", "copilot.microsoft.com", "cursor.com", "cursor.sh", "codeium.com", "windsurf.com", "huggingface.co", "perplexity.ai", "groq.com", "openrouter.ai", "mistral.ai", "x.ai", "grok.com", "poe.com", "midjourney.com", "elevenlabs.io")
    val devDomains = listOf("docker.io", "docker.com", "gcr.io", "pkg.dev", "npmjs.org", "npmjs.com", "github.com", "githubusercontent.com", "gitlab.com", "jetbrains.com", "stackoverflow.com", "firebase.google.com", "cloud.google.com", "googleapis.com", "gstatic.com", "vercel.com", "netlify.com", "cloudflare.com", "crates.io", "pypi.org", "nuget.org", "gradle.org", "maven.org", "oracle.com", "nvidia.com")
    val gamingDomains = listOf("epicgames.com", "unrealengine.com", "steampowered.com", "steamcommunity.com", "riotgames.com", "leagueoflegends.com", "valorant.com", "playstation.com", "xbox.com", "ea.com", "ubisoft.com", "battlenet.com", "discord.com", "discordapp.com", "discord.gg", "roblox.com", "minecraft.net")
    val streamingDomains = listOf("youtube.com", "googlevideo.com", "ytimg.com", "spotify.com", "netflix.com", "twitch.tv", "soundcloud.com", "vimeo.com", "reddit.com", "x.com", "twitter.com")
    val iranDomains = listOf(".ir", "shaparak.ir", "bmi.ir", "mellatbank.ir", "bankmellat.ir", "bsi.ir", "tejaratbank.ir", "sb24.ir", "bpi.ir", "refah-bank.ir", "aparat.com", "digikala.com", "snapp.ir", "divar.ir", "torob.com", "varzesh3.com", "telewebion.com", "filimo.com", "namava.ir", "cafebazaar.ir", "neshan.org", "balad.ir", "alibaba.ir", "sheypoor.com", "rubika.ir", "eitaa.com", "bale.ai", "gap.im")

    val defaultSources = listOf(
        SubSource("Curated Multi-Protocol (MatinGhanbari)", "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt", true, "", "Not fetched"),
        SubSource("VLESS Feed (barry-far)", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/vless.txt", true, "", "Not fetched"),
        SubSource("Trojan Feed (barry-far)", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/trojan.txt", false, "", "Not fetched"),
        SubSource("VMess Feed (barry-far)", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/vmess.txt", false, "", "Not fetched"),
        SubSource("Shadowsocks Feed (barry-far)", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Splitted-By-Protocol/ss.txt", false, "", "Not fetched"),
        SubSource("Hourly Tested Bundle (Au1rxx)", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt", true, "", "Not fetched"),
        SubSource("Top 100 Lowest-Delay Tested (0xRadikal)", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt", true, "", "Not fetched"),
        SubSource("Google-Ready Verified (0xRadikal)", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/google/configs.txt", true, "", "Not fetched"),
        SubSource("Fast Tested Pool (0xRadikal)", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt", false, "", "Not fetched"),
        SubSource("Hysteria2 UDP Feed (0xRadikal)", "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/protocols/hysteria2.txt", true, "", "Not fetched"),
        SubSource("Hourly Validated Feed (mohammadaz2)", "https://raw.githubusercontent.com/mohammadaz2/v2rayConfigsForYou/main/configs.txt", true, "", "Not fetched"),
        SubSource("United States - US (r3zarahimi)", "https://raw.githubusercontent.com/r3zarahimi/tg-v2ray-configs-every2h/main/regions/conf-US.txt", true, "US", "Not fetched"),
        SubSource("Germany - DE (r3zarahimi)", "https://raw.githubusercontent.com/r3zarahimi/tg-v2ray-configs-every2h/main/regions/conf-DE.txt", true, "DE", "Not fetched"),
        SubSource("Netherlands - NL (r3zarahimi)", "https://raw.githubusercontent.com/r3zarahimi/tg-v2ray-configs-every2h/main/regions/conf-NL.txt", true, "NL", "Not fetched"),
        SubSource("United Kingdom - UK (r3zarahimi)", "https://raw.githubusercontent.com/r3zarahimi/tg-v2ray-configs-every2h/main/regions/conf-UK.txt", true, "GB", "Not fetched"),
        SubSource("France - FR (r3zarahimi)", "https://raw.githubusercontent.com/r3zarahimi/tg-v2ray-configs-every2h/main/regions/conf-FR.txt", true, "FR", "Not fetched"),
        SubSource("Finland - FI (r3zarahimi)", "https://raw.githubusercontent.com/r3zarahimi/tg-v2ray-configs-every2h/main/regions/conf-FI.txt", true, "FI", "Not fetched"),
        SubSource("Turkey - TR (r3zarahimi)", "https://raw.githubusercontent.com/r3zarahimi/tg-v2ray-configs-every2h/main/regions/conf-TR.txt", false, "TR", "Not fetched"),
        SubSource("Large Merged Pool (mahdibland)", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt", false, "", "Not fetched")
    )

    val telegramDomains = listOf(
        "telegram.org",
        "t.me",
        "tdesktop.com",
        "telegra.ph",
        "telesco.pe",
        "tx.me",
        "tg.dev",
        "telegram-cdn.org",
        "cdn-telegram.org"
    )

    val telegramCidrs = listOf(
        "91.108.4.0/22",
        "91.108.8.0/22",
        "91.108.12.0/22",
        "91.108.16.0/22",
        "91.108.20.0/22",
        "91.108.56.0/22",
        "149.154.160.0/20",
        "185.76.151.0/24"
    )

    val aiEndpoints = listOf(
        EndpointResult("Google 204", "https://www.google.com/generate_204"),
        EndpointResult("Telegram", "https://api.telegram.org/"),
        EndpointResult("Gemini", "https://gemini.google.com/"),
        EndpointResult("AI Studio", "https://aistudio.google.com/"),
        EndpointResult("ChatGPT", "https://chatgpt.com/"),
        EndpointResult("Claude", "https://claude.ai/"),
        EndpointResult("GitHub", "https://github.com/")
    )

    fun splitDomains(raw: String): List<String> {
        if (raw.isBlank()) return emptyList()
        return raw.split('\r', '\n', ',', ';', ' ')
            .map { it.trim().lowercase(Locale.ROOT) }
            .map { it.removePrefix("https://").removePrefix("http://").substringBefore("/") }
            .filter { it.length > 1 }
            .distinct()
    }
}

object CountryHelper {
    private val names = mapOf(
        "US" to "United States",
        "DE" to "Germany",
        "NL" to "Netherlands",
        "GB" to "United Kingdom",
        "FR" to "France",
        "FI" to "Finland",
        "SE" to "Sweden",
        "CH" to "Switzerland",
        "PL" to "Poland",
        "CA" to "Canada",
        "TR" to "Turkey",
        "AE" to "UAE",
        "SG" to "Singapore",
        "JP" to "Japan",
        "HK" to "Hong Kong",
        "KR" to "South Korea",
        "IN" to "India",
        "AU" to "Australia",
        "IR" to "Iran",
        "RU" to "Russia",
        "XX" to "Global"
    )

    private val keywords = listOf(
        "united states" to "US", "usa" to "US", "america" to "US", "new york" to "US", "los angeles" to "US", "dallas" to "US", "miami" to "US", "chicago" to "US", "seattle" to "US", "ashburn" to "US",
        "germany" to "DE", "deutschland" to "DE", "frankfurt" to "DE", "berlin" to "DE", "munich" to "DE", "nuremberg" to "DE",
        "netherlands" to "NL", "holland" to "NL", "amsterdam" to "NL", "rotterdam" to "NL",
        "united kingdom" to "GB", "britain" to "GB", "england" to "GB", "london" to "GB",
        "france" to "FR", "paris" to "FR", "marseille" to "FR",
        "finland" to "FI", "helsinki" to "FI",
        "turkey" to "TR", "turkiye" to "TR", "istanbul" to "TR",
        "sweden" to "SE", "stockholm" to "SE",
        "switzerland" to "CH", "zurich" to "CH",
        "canada" to "CA", "toronto" to "CA",
        "poland" to "PL", "warsaw" to "PL",
        "singapore" to "SG", "japan" to "JP", "tokyo" to "JP",
        "hong kong" to "HK", "iran" to "IR", "russia" to "RU"
    )

    private val isoCodes = listOf(
        "US", "DE", "NL", "GB", "UK", "FR", "FI", "TR", "SE", "CH", "PL", "CA", "SG", "JP", "AE", "HK", "KR", "IN", "AU", "IT", "ES", "AT", "BE", "RO", "CZ", "NO", "DK", "IE", "IR", "RU"
    )

    fun label(code: String): String {
        val c = code.uppercase(Locale.ROOT).let { if (it == "UK") "GB" else it }
        return if (c == "XX" || c.isBlank()) "XX - Global" else "$c - ${names[c] ?: c}"
    }

    fun flag(code: String): String {
        val c = code.uppercase(Locale.ROOT).let { if (it == "UK") "GB" else it }
        if (c.length != 2 || c == "XX") return "\uD83C\uDF10"
        val first = 0x1F1E6 + (c[0] - 'A')
        val second = 0x1F1E6 + (c[1] - 'A')
        return String(Character.toChars(first)) + String(Character.toChars(second))
    }

    fun detect(name: String, host: String): String {
        // 1) Unicode regional indicator flag emoji
        var i = 0
        while (i < name.length - 1) {
            val cp1 = Character.codePointAt(name, i)
            val step1 = Character.charCount(cp1)
            if (cp1 in 0x1F1E6..0x1F1FF && i + step1 < name.length) {
                val cp2 = Character.codePointAt(name, i + step1)
                if (cp2 in 0x1F1E6..0x1F1FF) {
                    val code = "${('A' + (cp1 - 0x1F1E6))}${('A' + (cp2 - 0x1F1E6))}"
                    return if (code == "UK") "GB" else code
                }
            }
            i += step1
        }
        // 2) Keyword match
        val lower = name.lowercase(Locale.ROOT)
        for ((kw, cc) in keywords) {
            if (lower.contains(kw)) return cc
        }
        // 3) ISO token match
        val upper = name.uppercase(Locale.ROOT)
        for (cc in isoCodes) {
            val rx = Regex("(^|[^A-Z])$cc([^A-Z]|$)")
            if (rx.containsMatchIn(upper)) return if (cc == "UK") "GB" else cc
        }
        // 4) Host ccTLD fallback
        val lh = host.lowercase(Locale.ROOT)
        if (lh.endsWith(".de")) return "DE"
        if (lh.endsWith(".nl")) return "NL"
        if (lh.endsWith(".fr")) return "FR"
        if (lh.endsWith(".fi")) return "FI"
        if (lh.endsWith(".uk")) return "GB"
        if (lh.endsWith(".tr")) return "TR"
        if (lh.endsWith(".us")) return "US"
        if (lh.endsWith(".ir")) return "IR"
        return "XX"
    }
}

object UriParser {
    private val schemeRegex = Regex("(vless|vmess|trojan|ss|hy2|hysteria2|tuic|wg|wireguard)://", RegexOption.IGNORE_CASE)

    fun decodeBase64(input: String): String {
        return try {
            val clean = input.trim().replace("\\s".toRegex(), "").replace('-', '+').replace('_', '/')
            val padded = clean + "=".repeat((4 - clean.length % 4) % 4)
            String(Base64.decode(padded, Base64.DEFAULT), Charsets.UTF_8)
        } catch (_: Exception) {
            ""
        }
    }

    fun inferTypeInfo(protocol: String, uri: String): String {
        val low = uri.lowercase(Locale.ROOT)
        return when (protocol) {
            "hy2" -> "QUIC/UDP"
            "tuic" -> "QUIC/UDP"
            "wireguard" -> "UDP Tunnel"
            "ss" -> "Cipher/TCP"
            else -> when {
                low.contains("security=reality") || low.contains("pbk=") -> "Reality/TCP"
                low.contains("type=ws") || low.contains("net=ws") -> "TLS/WS"
                low.contains("type=grpc") || low.contains("net=grpc") -> "TLS/gRPC"
                low.contains("security=tls") -> "TLS/TCP"
                else -> "TCP"
            }
        }
    }

    fun parseText(raw: String, source: String, defaultCountry: String = "", limit: Int = 200): List<ServerEntry> {
        if (raw.isBlank()) return emptyList()
        var text = raw.trim()
        if (!schemeRegex.containsMatchIn(text)) {
            val decoded = decodeBase64(text)
            if (decoded.isNotBlank()) text = decoded
        }
        val out = mutableListOf<ServerEntry>()
        val lines = text.split('\r', '\n')
        for (rawLine in lines) {
            if (out.size >= limit) break
            val line = rawLine.trim()
            if (line.length < 10 || line.startsWith("#")) continue
            val item = parseLine(line, source, defaultCountry)
            if (item != null) out.add(item)
        }
        return out
    }

    fun parseLine(line: String, source: String, defaultCountry: String = ""): ServerEntry? {
        return try {
            when {
                line.startsWith("vmess://", true) -> parseVmess(line, source, defaultCountry)
                line.startsWith("ss://", true) -> parseSs(line, source, defaultCountry)
                else -> parseGeneric(line, source, defaultCountry)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun unesc(s: String): String = try {
        URLDecoder.decode(s, "UTF-8")
    } catch (_: Exception) {
        s
    }

    private fun parseGeneric(line: String, source: String, defaultCountry: String): ServerEntry? {
        val (proto, norm) = when {
            line.startsWith("vless://", true) -> "vless" to line
            line.startsWith("trojan://", true) -> "trojan" to line
            line.startsWith("hy2://", true) -> "hy2" to ("hysteria2://" + line.substring(6))
            line.startsWith("hysteria2://", true) -> "hy2" to line
            line.startsWith("tuic://", true) -> "tuic" to line
            line.startsWith("wg://", true) -> "wireguard" to ("wireguard://" + line.substring(5))
            line.startsWith("wireguard://", true) -> "wireguard" to line
            else -> return null
        }
        val u = URI(norm)
        val host = (u.host ?: "").trim('[', ']')
        if (host.isBlank()) return null
        val port = if (u.port > 0) u.port else if (proto == "wireguard") 51820 else 443
        var name = unesc(u.rawFragment ?: "").trim()
        if (name.isBlank()) name = "${proto.uppercase(Locale.ROOT)} $host:$port"
        if (name.length > 64) name = name.substring(0, 64)
        var cc = CountryHelper.detect(name, host)
        if (cc == "XX" && defaultCountry.isNotBlank()) cc = defaultCountry
        return ServerEntry(
            id = "$proto-$host-$port-${name.hashCode()}",
            name = name,
            protocol = proto,
            typeInfo = inferTypeInfo(proto, line),
            host = host,
            port = port,
            countryCode = cc,
            rawUri = line,
            source = source
        )
    }

    private fun parseVmess(line: String, source: String, defaultCountry: String): ServerEntry? {
        val jsonText = decodeBase64(line.substring(8))
        if (jsonText.isBlank()) return null
        val obj = JSONObject(jsonText)
        val host = obj.optString("add", "").trim()
        val port = obj.optString("port", "443").toIntOrNull() ?: 443
        if (host.isBlank()) return null
        val name = obj.optString("ps", "VMess $host:$port").ifBlank { "VMess $host:$port" }.take(64)
        val net = obj.optString("net", "tcp").lowercase(Locale.ROOT)
        val tls = obj.optString("tls", "").lowercase(Locale.ROOT)
        val typeInfo = when {
            net == "ws" -> if (tls == "tls") "TLS/WS" else "WS"
            net == "grpc" -> if (tls == "tls") "TLS/gRPC" else "gRPC"
            tls == "tls" -> "TLS/TCP"
            else -> "TCP"
        }
        var cc = CountryHelper.detect(name, host)
        if (cc == "XX" && defaultCountry.isNotBlank()) cc = defaultCountry
        return ServerEntry(
            id = "vmess-$host-$port-${name.hashCode()}",
            name = name,
            protocol = "vmess",
            typeInfo = typeInfo,
            host = host,
            port = port,
            countryCode = cc,
            rawUri = line,
            source = source
        )
    }

    private fun parseSs(line: String, source: String, defaultCountry: String): ServerEntry? {
        val fragIdx = line.indexOf('#')
        val nameRaw = if (fragIdx >= 0) unesc(line.substring(fragIdx + 1)).trim() else ""
        val body = (if (fragIdx >= 0) line.substring(5, fragIdx) else line.substring(5)).substringBefore('?')
        val hostPort = if (body.contains('@')) {
            body.substringAfterLast('@')
        } else {
            val decoded = decodeBase64(body)
            if (!decoded.contains('@')) return null
            decoded.substringAfterLast('@')
        }
        val colonIdx = hostPort.lastIndexOf(':')
        if (colonIdx <= 0) return null
        val host = hostPort.substring(0, colonIdx).trim('[', ']')
        val port = hostPort.substring(colonIdx + 1).toIntOrNull() ?: return null
        val name = nameRaw.ifBlank { "SS $host:$port" }.take(64)
        var cc = CountryHelper.detect(name, host)
        if (cc == "XX" && defaultCountry.isNotBlank()) cc = defaultCountry
        return ServerEntry(
            id = "ss-$host-$port-${name.hashCode()}",
            name = name,
            protocol = "ss",
            typeInfo = "Cipher/TCP",
            host = host,
            port = port,
            countryCode = cc,
            rawUri = line,
            source = source
        )
    }

    fun serversToJson(list: List<ServerEntry>): String {
        val arr = JSONArray()
        for (s in list) {
            arr.put(JSONObject().apply {
                put("id", s.id)
                put("name", s.name)
                put("protocol", s.protocol)
                put("typeInfo", s.typeInfo)
                put("host", s.host)
                put("port", s.port)
                put("countryCode", s.countryCode)
                put("rawUri", s.rawUri)
                put("source", s.source)
                if (s.latencyMs > 0) put("latencyMs", s.latencyMs)
                put("status", s.status)
            })
        }
        return arr.toString()
    }

    fun serversFromJson(raw: String): List<ServerEntry> {
        return try {
            val arr = JSONArray(raw)
            val list = mutableListOf<ServerEntry>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val host = o.optString("host", "")
                if (host.isBlank()) continue
                val proto = o.optString("protocol", "vless").lowercase(Locale.ROOT)
                val uri = o.optString("rawUri", "")
                val name = o.optString("name", "Server")
                var cc = o.optString("countryCode", "XX").uppercase(Locale.ROOT)
                if (cc.isBlank() || cc == "XX") cc = CountryHelper.detect(name, host)
                val lat = o.optInt("latencyMs", -1)
                list.add(
                    ServerEntry(
                        id = o.optString("id", "$proto-$host-$i"),
                        name = name,
                        protocol = proto,
                        typeInfo = o.optString("typeInfo", inferTypeInfo(proto, uri)),
                        host = host,
                        port = o.optInt("port", 443),
                        countryCode = cc,
                        rawUri = uri,
                        source = o.optString("source", "bundle"),
                        latencyMs = lat,
                        status = o.optString("status", if (lat > 0) "tcp" else "untested")
                    )
                )
            }
            list
        } catch (_: Exception) {
            emptyList()
        }
    }
}
