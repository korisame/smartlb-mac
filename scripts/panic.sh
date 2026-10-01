#!/bin/bash
# SmartLB PANIC MODE: ripristina internet a default macOS.
# Non dipende da nessun binario del progetto. Usa solo comandi macOS.
set +e

echo "==================================================="
echo " SmartLB PANIC MODE"
echo "==================================================="
echo

echo "[1/6] killing smartlbd + smartlb-guard..."
pkill -9 -f "smartlb-mac/bin/smartlbd" 2>/dev/null
pkill -9 -f "smartlb-mac/bin/smartlb-guard" 2>/dev/null
pkill -9 smartlbd 2>/dev/null
pkill -9 smartlb-guard 2>/dev/null
echo "      ok"

echo "[2/6] disinstallo i LaunchAgent + azzero lo stato desiderato..."
launchctl bootout "gui/$(id -u)/com.shaun.smartlbd" 2>/dev/null
launchctl bootout "gui/$(id -u)/com.shaun.smartlb-guard" 2>/dev/null
rm -f "$HOME/.config/smartlb/proxy-desired" 2>/dev/null
rm -f "$HOME/.config/smartlb/app-heartbeat" 2>/dev/null
echo "      ok"

echo "[3/6] spengo proxy + reset bypass su tutte le reti..."
SERVICES=$(networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | grep -v '^\*')
while IFS= read -r svc; do
    [ -z "$svc" ] && continue
    networksetup -setsocksfirewallproxystate "$svc" off  >/dev/null 2>&1
    networksetup -setwebproxystate          "$svc" off  >/dev/null 2>&1
    networksetup -setsecurewebproxystate    "$svc" off  >/dev/null 2>&1
    networksetup -setftpproxystate          "$svc" off  >/dev/null 2>&1
    networksetup -setstreamingproxystate    "$svc" off  >/dev/null 2>&1
    networksetup -setgopherproxystate       "$svc" off  >/dev/null 2>&1
    networksetup -setautoproxystate         "$svc" off  >/dev/null 2>&1
    networksetup -setproxyautodiscovery     "$svc" off  >/dev/null 2>&1
    networksetup -setproxybypassdomains     "$svc" "*.local" "169.254/16" >/dev/null 2>&1
    echo "      $svc: pulito"
done <<< "$SERVICES"

echo "[4/6] flush pf anchor smartlb (se presente)..."
sudo -n pfctl -a smartlb -F all >/dev/null 2>&1
echo "      ok"

echo "[5/6] chiudo menubar..."
pkill -f "SmartLB.app/Contents/MacOS/SmartLB" 2>/dev/null
echo "      ok"

echo "[6/6] verifica:"
P=$(/usr/sbin/scutil --proxy 2>/dev/null)
for k in HTTPEnable HTTPSEnable SOCKSEnable ProxyAutoConfigEnable; do
    v=$(echo "$P" | grep "$k" | awk '{print $3}')
    echo "      $k=${v:-0}"
done
echo
echo " OK. Apri Safari e prova https://apple.com"
echo "==================================================="
exit 0
