# SmartLB Raycast Script Commands

5 zero-dependency local Script Commands calling your installed `smartlbctl` / `smartlb-dl` binaries.

## Commands Included
- `smartlb-status.sh`: Inline menu bar / Raycast status (admitted links, Mbps, RPM, Call Shield state).
- `smartlb-toggle-call-shield.sh`: Switch Call Shield between `auto`, `on`, and `off`.
- `smartlb-speedtest.sh`: Run the local per-link + aggregate speedtest and print the Markdown card.
- `smartlb-download.sh`: Hand off an HTTPS download to `~/Downloads` using resumable multi-link chunks.
- `smartlb-profile.sh`: Bind the currently connected Wi-Fi SSID to a `home`, `office`, `travel`, or `roaming` preset.

## Setup
1. Open **Raycast Settings -> Extensions -> Script Commands**.
2. Click **Add Script Directory** and choose `integrations/raycast/`.
3. If `smartlbctl` / `smartlb-dl` live outside Raycast's default `PATH`, export `SMARTLBCTL` or link them under `/opt/homebrew/bin` or `/usr/local/bin` (the scripts also fall back to `~/.local/share/smartlb/bin/`).
