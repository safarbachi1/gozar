Gozar Android v5 — Standalone VPN APK (Built-in sing-box v1.12.12 core)
========================================================================

Highlights:
- Embeds the official SagerNet/sing-box v1.12.12 Go core (libbox.aar) directly inside the APK — NO external sing-box/SFA app required.
- Creates a real Android VPN profile via VpnService with system permission dialog, live foreground notification, elapsed timer, and Disconnect button.
- Crisp light Material 3 UI with full Persian RTL & English LTR support.
- Full Gozar v5 parity: Home, dedicated Anti-Sanction & AI Flow tab, 7 DNS presets, 5 domain packs (AI & Antigravity, Dev, Gaming, Media, Iran Direct), real per-server Google URL testing (generate_204) via built-in sing-box core, real AI endpoint check routed through the active tunnel, Country/Protocol/Status filters, TCP ping, 19 live GitHub feeds, and manual Base64/WireGuard import.
- Optimized with R8 minification, resource shrinking, legacy jniLibs compression, and ABI splits (arm64-v8a / armeabi-v7a).
- Bundled with 20 seeded servers in assets/servers.json.

Build automatically with GitHub Actions:
1. Push / replace these files in your GitHub repository.
2. Open the Actions tab and run "Build Gozar Android APK".
3. First run compiles official sing-box v1.12.12 (~5-7 min; cached for subsequent ~1 min builds).
4. Download your architecture APK (usually arm64-v8a) from Gozar-Standalone-Android-APKs artifacts and install on Android 7.0+.
