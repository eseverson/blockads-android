<div align="center">      
  <img src="docs/images/icon.png" width="128" height="128">
  <h1>BlockAds</h1>
  <p><strong>BlockAds</strong> is a free, open-source ad blocker for Android.</p>
<p>It blocks ads, trackers, and malware system-wide using local VPN-based DNS filtering — no root required, no data collection.</p>
</div> 

---  

## Screenshots

<div align="center">
  <img src="docs/images/screenshots/1.png" width="200">
  <img src="docs/images/screenshots/2.png" width="200">
  <img src="docs/images/screenshots/3.png" width="200">
  <img src="docs/images/screenshots/4.png" width="200">
  <img src="docs/images/screenshots/5.png" width="200">
  <img src="docs/images/screenshots/6.png" width="200">
</div>

---

## Features

**Blocking**
* DNS filtering through a local VpnService, or through iptables redirection on rooted devices
* Built-in filter lists (StevenBlack, AdGuard DNS, EasyList, and others) plus custom list URLs, updated every 6 to 48 hours
* Custom block and allow rules, per-app bypass, and Safe Search enforcement
* Per-app firewall that cuts Wi-Fi or mobile access for chosen apps, optionally on a schedule
* Optional HTTPS filtering for selected browsers: per-app MITM with cosmetic CSS and scriptlet injection, with a curated passthrough list (`app/src/main/assets/https_passthrough.txt`) for banking, payment and government apps

**DNS and tunneling**
* Upstream DNS over plain UDP, DoH, DoH3, DoT, DoQ and ODoH, with a DNS leak test
* WireGuard and AmneziaWG profile import with split tunneling
* Proxy outbound over Shadowsocks, Trojan, VLESS, VMess, Hysteria 2, TUIC and MASQUE
* Trusted networks that pause filtering on chosen Wi-Fi networks

**Everything else**
* Searchable live DNS query log
* Settings backup and restore
* Quick Settings tile, and start on boot
* No accounts or telemetry; logs and settings stay on the device

---  

## Build Instructions

### Requirements

* JDK 17 to run Gradle, plus JDK 21 for unit tests (resolved through Gradle toolchains)
* Android SDK with NDK `26.1.10909125`; compileSdk 37.1, minSdk 24
* Go 1.26+ and [sagernet/gomobile](https://github.com/sagernet/gomobile) (`gomobile init` once) for the tunnel in `tunnel/`, which every build compiles from source. See [docs/TUNNEL.md](docs/TUNNEL.md).

### Building

```bash
./gradlew :app:assembleDebug          # debug APK, including the Go tunnel
./gradlew :app:testDebugUnitTest      # unit tests
./gradlew buildGoTunnel               # just tunnel.aar
./gradlew :app:bundleRelease          # needs a signing key in key.properties
```

---  

## How It Works

BlockAds routes DNS queries locally either through a VpnService (Vpn Mode) or via iptables redirection (Root Proxy Mode). These queries are matched against loaded filter lists using a memory-efficient Trie data structure. Matching queries are blocked locally, while all other traffic passes through normally — no data leaves your device.

When HTTPS Filtering is enabled, a userspace TCP/IP stack (gVisor netstack via tun2socks) terminates each TCP/UDP flow in Go, looks up the owning app UID via Android's `ConnectivityManager.getConnectionOwnerUid()`, and only MITMs flows from selected browsers. Cert-pinned apps and the 284-domain curated passthrough list bypass MITM cleanly. Cosmetic CSS rules and EasyList `##+js(…)` / AdGuard `#%#//scriptlet(…)` scriptlets are injected into HTML responses via a tiny in-memory local asset host.

---  

## License

This project is licensed under the **GNU General Public License v3.0**.  
You are free to use, modify, and distribute it under the terms of the license.  
See the full [LICENSE](LICENSE) file for details.

---  

## Credits

* Developed and maintained by [Nguyen Quang Minh](https://github.com/nqmgaming)
