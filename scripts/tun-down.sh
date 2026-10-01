#!/bin/bash
# Spegne la modalita' TUN e torna alla connessione default.
#   sudo bash scripts/tun-down.sh
set +e
PIDF="/tmp/smartlb-tun.pid"
GPIDF="/tmp/smartlb-tun-guard.pid"

if [ "$(id -u)" != "0" ]; then echo "Serve sudo: sudo bash scripts/tun-down.sh"; exit 1; fi

# ferma guardiano e TUN (via launchd). Il teardown di smartlb-tun rimuove le
# rotte e il kernel distrugge la utun -> torna la default fisica.
launchctl remove com.shaun.smartlb-tun-guard 2>/dev/null
launchctl remove com.shaun.smartlb-tun 2>/dev/null
pkill -9 -f "/tmp/smartlb-tun-guard.sh" 2>/dev/null
pkill -TERM -f "bin/smartlb-tun" 2>/dev/null; sleep 2; pkill -9 -f "bin/smartlb-tun" 2>/dev/null
rm -f "$PIDF" "$GPIDF"
sleep 2

# riavvia il core SOCKS completo (daemon+guard+app), come utente
if [ -n "$SUDO_USER" ]; then
  U="/Users/$SUDO_USER/ClaudeCode/smartlb-mac"
  sudo -u "$SUDO_USER" bash -c "nohup '$U/bin/smartlbd' >/tmp/smartlbd.err.log 2>&1 & nohup '$U/bin/smartlb-guard' >/tmp/smartlb-guard.log 2>&1 &" 2>/dev/null
  sleep 2
  sudo -u "$SUDO_USER" open "$U/SmartLB.app" 2>/dev/null
fi

if curl -s --max-time 5 http://captive.apple.com/hotspot-detect.html 2>/dev/null | grep -q Success; then
  echo "TUN spenta, core SOCKS riavviato. Internet default OK."
else
  echo "TUN spenta. Se internet non risponde apri l'app SmartLB o riavvia il Wi-Fi."
fi
