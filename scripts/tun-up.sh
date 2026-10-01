#!/bin/bash
# Attiva la modalita' TUN (cattura TUTTO il traffico, anche QUIC/UDP) IN
# SICUREZZA. Va lanciato con sudo:  sudo bash scripts/tun-up.sh
#
# Sicurezze integrate (pensate per la regola numero uno: internet non si deve
# mai bloccare):
#   1. Prima di attivare, salva lo stato e spegne il proxy SOCKS.
#   2. Avvia smartlb-tun e VERIFICA da solo che internet funzioni davvero
#      attraverso la TUN. Se il test fallisce, smonta tutto e torna default.
#   3. Lascia in piedi un guardiano che ogni 2s controlla internet: se la TUN
#      dovesse rompere la connessione, uccide smartlb-tun entro pochi secondi
#      (la utun sparisce, la rotta fisica torna da sola). Auto-heal.
#
# Per spegnere:  sudo bash scripts/tun-down.sh
set +e
BASE="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$BASE/bin/smartlb-tun"
PIDF="/tmp/smartlb-tun.pid"
GPIDF="/tmp/smartlb-tun-guard.pid"
LOG="/tmp/smartlb-tun.log"
TESTURL="http://captive.apple.com/hotspot-detect.html"

if [ "$(id -u)" != "0" ]; then echo "Serve sudo: sudo bash scripts/tun-up.sh"; exit 1; fi

restore_socks(){
  sudo -u "$SUDO_USER" bash -c "nohup '$BASE/bin/smartlbd' >/tmp/smartlbd.err.log 2>&1 & nohup '$BASE/bin/smartlb-guard' >/tmp/smartlb-guard.log 2>&1 &" 2>/dev/null
  sleep 2
  sudo -u "$SUDO_USER" open "$BASE/SmartLB.app" 2>/dev/null
}

# net_ok: verifica internet SENZA dipendere dal DNS (usa anche un IP diretto),
# cosi' il self-test non fallisce per un singolo intoppo.
net_ok(){
  curl -s --max-time 5 "$TESTURL" 2>/dev/null | grep -q Success && return 0
  curl -s --max-time 5 -o /dev/null "http://1.1.1.1/" 2>/dev/null && return 0
  curl -s --max-time 6 -o /dev/null --resolve "example.com:80:104.20.23.154" "http://example.com/" 2>/dev/null && return 0
  return 1
}

echo "[1/5] fermo TUTTO il core SOCKS (app+daemon+guard+proxy) per liberare la rete"
pkill -f "SmartLB.app/Contents/MacOS/SmartLB" 2>/dev/null
rm -f "/Users/$SUDO_USER/.config/smartlb/app-heartbeat" 2>/dev/null
sudo -u "$SUDO_USER" "$BASE/bin/smartlbctl" sysproxy-off >/dev/null 2>&1
pkill -f "bin/smartlbd" 2>/dev/null
pkill -f "bin/smartlb-guard" 2>/dev/null
sleep 2

echo "[2/5] verifico che internet funzioni PRIMA (baseline)"
if ! net_ok; then echo "  Attenzione: nessun internet ora. Esco senza toccare nulla."; exit 1; fi

echo "[3/5] avvio smartlb-tun (via launchd)"
launchctl remove com.shaun.smartlb-tun 2>/dev/null
launchctl submit -l com.shaun.smartlb-tun -o "$LOG" -e "$LOG" -- "$BIN"
sleep 12
TPID=$(pgrep -f "bin/smartlb-tun" | head -1)
echo "$TPID" > "$PIDF"
if [ -z "$TPID" ]; then
  echo "  smartlb-tun non e' partito. Log:"; tail -8 "$LOG"
  launchctl remove com.shaun.smartlb-tun 2>/dev/null
  restore_socks
  exit 1
fi

echo "[4/5] TEST: internet funziona ATTRAVERSO la TUN?"
ok=0
for i in $(seq 1 10); do net_ok && { ok=1; break; }; sleep 2; done
if [ "$ok" != "1" ]; then
  echo "  TEST FALLITO: la TUN non instrada bene. Smonto e torno default."
  launchctl remove com.shaun.smartlb-tun 2>/dev/null
  pkill -9 -f "bin/smartlb-tun" 2>/dev/null
  rm -f "$PIDF"
  sleep 2
  echo "  --- perche' il self-test fallisce (curl verbose verso 1.1.1.1 via TUN) ---"
  curl -v --max-time 6 -o /dev/null "http://1.1.1.1/" 2>&1 | grep -E "Trying|Connected|Recv|Empty|timed|refused|Could not|HTTP" | head -6
  echo "  --- diag daemon + errori dial ---"
  grep -E "diag:|\[dial\]" "$LOG" | tail -8
  restore_socks
  if net_ok; then echo "  Internet ripristinato (core SOCKS riavviato)."; else echo "  Ripristino..."; fi
  exit 1
fi
echo "  OK: internet passa dalla TUN."

echo "[5/5] avvio il guardiano di sicurezza (auto-heal)"
cat > /tmp/smartlb-tun-guard.sh <<'GUARD'
#!/bin/bash
set +e
TESTURL="http://captive.apple.com/hotspot-detect.html"
fails=0
while true; do
  sleep 2
  if ! pgrep -f "bin/smartlb-tun" >/dev/null 2>&1; then exit 0; fi
  if curl -s --max-time 4 "$TESTURL" 2>/dev/null | grep -q Success; then
    fails=0
  else
    fails=$((fails+1))
    if [ $fails -ge 3 ]; then
      launchctl remove com.shaun.smartlb-tun 2>/dev/null
      pkill -9 -f "bin/smartlb-tun" 2>/dev/null
      exit 0
    fi
  fi
done
GUARD
chmod +x /tmp/smartlb-tun-guard.sh
launchctl remove com.shaun.smartlb-tun-guard 2>/dev/null
launchctl submit -l com.shaun.smartlb-tun-guard -o /tmp/smartlb-tun-guard.log -e /tmp/smartlb-tun-guard.log -- /bin/bash /tmp/smartlb-tun-guard.sh

echo
echo "TUN ATTIVA e verificata. Tutto il traffico (anche QUIC) passa dai due link."
echo "Per spegnere e tornare al core SOCKS:  sudo bash scripts/tun-down.sh"
