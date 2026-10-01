#!/bin/bash
# Debug SICURO della TUN: instrada UN SOLO IP (example.com) nella utun e verifica
# che il forwarding funzioni. Il resto di internet resta sulla connessione
# fisica, quindi non si puo' rompere niente. Lanciare con sudo.
set +e
BASE="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$BASE/bin/smartlb-tun"
LOG="/tmp/smartlb-tun-test.log"

IP=$(dscacheutil -q host -a name example.com 2>/dev/null | awk '/ip_address/{print $2; exit}')
[ -z "$IP" ] && IP=$(ping -c1 -t1 example.com 2>/dev/null | sed -n 's/.*(\([0-9.]*\)).*/\1/p' | head -1)
if [ -z "$IP" ]; then echo "no IP per example.com"; exit 1; fi
echo "test IP (example.com) = $IP"

launchctl remove com.shaun.smartlb-tun-test 2>/dev/null
pkill -9 -f "bin/smartlb-tun" 2>/dev/null
sleep 1
launchctl submit -l com.shaun.smartlb-tun-test -o "$LOG" -e "$LOG" -- "$BIN" -testip "$IP"
sleep 4

echo "=== la utun esiste e la rotta cattura $IP? ==="
UT=$(ifconfig 2>/dev/null | grep -oE '^utun[0-9]+' | tail -1)
echo "  utun creata: $(grep 'utun creato' $LOG | tail -1 | grep -oE 'utun[0-9]+')"
echo "  route get $IP -> $(route -n get "$IP" 2>/dev/null | awk '/interface:/{print $2}')"
echo "  host route in tabella: $(netstat -rn -f inet 2>/dev/null | grep "$IP" | head -1)"
echo "=== TCP: il traffico verso $IP passa dalla TUN? ==="
curl -s --max-time 8 -o /dev/null -w "  http_code=%{http_code} time=%{time_total}s\n" --resolve "example.com:80:$IP" "http://example.com/"
echo "=== UDP/DNS: instrado 1.1.1.1 nella TUN e interrogo il DNS via UDP ==="
UT2=$(ifconfig 2>/dev/null | grep -oE '^utun[0-9]+' | tail -1)
/sbin/route -q -n add -host 1.1.1.1 -interface "$UT2" 2>/dev/null
dig +time=4 +tries=1 @1.1.1.1 example.com A 2>/dev/null | grep -E "status:|IN\s+A" | head -3 || echo "  dig fallito (UDP forwarding?)"
/sbin/route -q -n delete -host 1.1.1.1 -interface "$UT2" 2>/dev/null
sleep 2
echo "=== diagnostica (contatori pacchetti/flussi) ==="
grep -E "diag|utun creato|TEST" "$LOG" | tail -4
echo "=== stop test ==="
launchctl remove com.shaun.smartlb-tun-test 2>/dev/null
pkill -9 -f "bin/smartlb-tun" 2>/dev/null
sleep 1
echo "fatto (internet generale mai toccato)"
