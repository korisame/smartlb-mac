# SmartLB Apple Shortcuts Integration

Automate SmartLB from macOS Shortcuts (Focus modes, calendar triggers, travel profiles, Downloads quick actions) using the built-in **Run Shell Script** action (`zsh`). Zero external services needed.

Make sure `/opt/homebrew/bin` or `$HOME/.local/share/smartlb/bin` is referenced directly in Shortcuts because Shortcuts does not load interactive `~/.zshrc` `PATH` additions.

## Example Shortcuts Recipes

### 1. Travel & Roaming Focus Automation
Trigger: When entering a **Travel** Focus mode -> **Run Shell Script**:
```zsh
CTL="${HOME}/.local/share/smartlb/bin/smartlbctl"
[ -x /opt/homebrew/bin/smartlbctl ] && CTL="/opt/homebrew/bin/smartlbctl"
"$CTL" budgets set cellular --daily-gb 2 --pause-bulk 90
"$CTL" call-shield auto
```

### 2. Instant Call Shield ("Join Meeting" Shortcut)
```zsh
CTL="${HOME}/.local/share/smartlb/bin/smartlbctl"
[ -x /opt/homebrew/bin/smartlbctl ] && CTL="/opt/homebrew/bin/smartlbctl"
"$CTL" call-shield on
```

### 3. Multi-Link Share Sheet Downloader
Accepts **URLs** from Share Sheet -> **Run Shell Script** (Pass Input: `as arguments`):
```zsh
DL="${HOME}/.local/share/smartlb/bin/smartlb-dl"
[ -x /opt/homebrew/bin/smartlb-dl ] && DL="/opt/homebrew/bin/smartlb-dl"
for url in "$@"; do
  name="$(basename "${url%%\?*}")"
  "$DL" "$url" --out "$HOME/Downloads/${name:-download.bin}" --resumable --detach
done
```

### 4. Aggregate Speedtest to Clipboard
**Run Shell Script** -> **Copy Output to Clipboard**:
```zsh
CTL="${HOME}/.local/share/smartlb/bin/smartlbctl"
[ -x /opt/homebrew/bin/smartlbctl ] && CTL="/opt/homebrew/bin/smartlbctl"
"$CTL" speedtest --markdown
```
