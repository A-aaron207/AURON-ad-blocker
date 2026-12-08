# Pi-AdBlock — Lightweight Network Ad Blocker for Raspberry Pi

A self-contained, Pi-hole-style DNS sinkhole and web dashboard built on `dnsmasq` + Python Flask. Designed to run smoothly on even a **512 MB Raspberry Pi Zero 2 W**.

## Features

- **DNS Sinkhole (`dnsmasq` on port 53):** Blocks ads, trackers, and malware network-wide (`0.0.0.0`).
- **Curated & Custom Blocklists:** Includes StevenBlack Unified, AdAway Mobile Ads, and HaGeZi Multi Light, plus custom blocklist URLs.
- **Custom Allowlist & Blacklist:** 1-click allow/block rules from the query log or manual domain entry.
- **Upstream DNS Presets:** Switch between Cloudflare (`1.1.1.1`), Quad9 (`9.9.9.9`), Google (`8.8.8.8`), and AdGuard (`94.140.14.14`).
- **Live Telemetry:** Total queries, blocked count, block percentage, top blocked domains, and recent query log.
- **Pause / Resume:** Temporarily pause ad blocking for 5 minutes without dropping DNS resolution.

## Quick Install (Raspberry Pi OS / Debian)

```bash
git clone <YOUR_GITHUB_REPO_URL> ~/pi-adblock
cd ~/pi-adblock
sudo bash install.sh
```

Then:
1. Open the dashboard at `http://<PI_IP>:8080`.
2. Set your **Router DHCP DNS** (or device Wi-Fi DNS) to `<PI_IP>`.

## Run Tests

```bash
python3 tests/test_adblock.py
```
