#!/bin/zsh
# Isolated diagnostic: browser downloads via two logical loopback paths.
# It never edits the user's browser profiles, routes, or system proxy.
set -euo pipefail
umask 077

root="${0:A:h:h:h}"
daemon="${SMARTLB_DAEMON:-$root/rust/target/release/smartlbd-rust}"
pilot="${SMARTLB_PILOT:-$HOME/.claude/skills/mac-pilot/bin/pilot}"
[[ -x "$daemon" ]] || { print -u2 "Build the release daemon first, or set SMARTLB_DAEMON."; exit 2; }
[[ -x "$pilot" ]] || { print -u2 "MacPilot is required; set SMARTLB_PILOT."; exit 2; }
for tool in node rustc openssl curl jq; do
  (( $+commands[$tool] )) || { print -u2 "Missing required tool: $tool"; exit 2; }
done
[[ "$(uname -s)" == Darwin ]] || { print -u2 "This diagnostic requires macOS."; exit 2; }

work="$(mktemp -d "${TMPDIR:-/tmp}/smartlb-browser-XXXXXXXX")"
filename="${work:t}-artifact.bin"
active_profile=
active_pid=
cdp=
http_pid=
engine_pid=
filter1_pid=
filter2_pid=
h2_pid=
cleanup_failed=0

stop_browser() {
  [[ -n "$active_profile" ]] || return 0
  "$pilot" cdp kill "$cdp" --profile "$active_profile" >/dev/null || cleanup_failed=1
  local result command
  for _ in {1..50}; do
    result="$("$pilot" cdp owner "$cdp" 2>/dev/null || true)"
    command="$(ps -p "$active_pid" -o command= 2>/dev/null || true)"
    if print -r -- "$result" | jq -e '.owner == null' >/dev/null 2>&1 &&
       [[ "$command" != *"--user-data-dir=$active_profile"* ]]; then
      active_profile=
      active_pid=
      return 0
    fi
    sleep 0.1
  done
  cleanup_failed=1
}
cleanup() {
  trap - EXIT INT TERM
  stop_browser || cleanup_failed=1
  local pid
  for pid in "$filter2_pid" "$filter1_pid" "$engine_pid" "$h2_pid" "$http_pid"; do
    if [[ -n "$pid" ]] && ps -p "$pid" -o ppid= | awk -v parent="$$" '$1 == parent {found=1} END {exit !found}'; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done
  for pid in "$filter2_pid" "$filter1_pid" "$engine_pid" "$h2_pid" "$http_pid"; do
    [[ -z "$pid" ]] || wait "$pid" 2>/dev/null || true
  done
  if (( cleanup_failed == 0 )); then
    rm -r "$work"
  else
    print -u2 "Test files retained because the isolated browser did not stop: $work"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

rustc --edition 2024 -O "$root/tests/browser_parallel/http1_fixture.rs" -o "$work/SmartLB-HTTP1-Fixture"
rustc --edition 2024 -O "$root/tests/browser_parallel/socks_filter.rs" -o "$work/SmartLB-Test-SOCKS-Filter"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$work/test-key.pem" -out "$work/test-cert.pem" -days 1 \
  -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' >/dev/null 2>&1

"$work/SmartLB-HTTP1-Fixture" "$work" "$filename" > "$work/ports" 2> "$work/http1.log" &
http_pid=$!
for _ in {1..100}; do [[ -s "$work/ports" ]] && break; sleep 0.1; done
read -r http socks status_port cdp unused index < "$work/ports"
[[ -n "$index" ]]
jq -n --argjson idx "$index" \
  '[{name:"fixture-a",hardware_port:"Controlled A",index:$idx,ipv4:"127.0.0.1",ipv6:[],gateway:"",dns:[],network:"controlled",epoch:0,cellular:false},
    {name:"fixture-b",hardware_port:"Controlled B",index:$idx,ipv4:"127.0.0.1",ipv6:[],gateway:"",dns:[],network:"controlled",epoch:0,cellular:false}]' > "$work/interfaces.json"
mkdir -p "$work/engine"
"$daemon" --socks "127.0.0.1:$socks" --status "127.0.0.1:$status_port" \
  --interfaces-json "$work/interfaces.json" --config-dir "$work/engine" --allow-loopback-tests > "$work/engine.log" 2>&1 &
engine_pid=$!
ready=false
for _ in {1..100}; do
  if curl --noproxy '*' --max-time 1 -sS "http://127.0.0.1:$status_port/status" 2>/dev/null |
      jq -e '(.ifaces | length) == 2 and ([.ifaces[].ipv4_health] | all(. == "active"))' >/dev/null; then
    ready=true
    break
  fi
  sleep 0.1
done
[[ "$ready" == true ]]

"$work/SmartLB-Test-SOCKS-Filter" "$socks" "$http" > "$work/filter1.port" 2> "$work/filter1.log" &
filter1_pid=$!
node "$root/tests/browser_parallel/http2_fixture.mjs" "$work" "$filename" > "$work/h2.port" 2> "$work/h2.log" &
h2_pid=$!
for _ in {1..100}; do [[ -s "$work/filter1.port" && -s "$work/h2.port" ]] && break; sleep 0.1; done
read -r filter1 < "$work/filter1.port"
read -r h2 < "$work/h2.port"
"$work/SmartLB-Test-SOCKS-Filter" "$socks" "$h2" > "$work/filter2.port" 2> "$work/filter2.log" &
filter2_pid=$!
for _ in {1..100}; do [[ -s "$work/filter2.port" ]] && break; sleep 0.1; done
read -r filter2 < "$work/filter2.port"

start_browser() {
  local name="$1" enabled="$2" proxy="$3"
  local profile="$work/profile-$name"
  mkdir -p "$profile/Default" "$work/download-$name"
  if [[ "$enabled" == true ]]; then
    print -r -- '{"browser":{"enabled_labs_experiments":["enable-parallel-downloading@1"]}}' > "$profile/Local State"
  else
    print -r -- '{}' > "$profile/Local State"
  fi
  jq -n --arg proxy "socks5://127.0.0.1:$proxy" --arg directory "$work/download-$name" \
    '{proxy:{mode:"fixed_servers",server:$proxy,bypass_list:"<-loopback>"},download:{default_directory:$directory,prompt_for_download:false,directory_upgrade:true}}' > "$profile/Default/Preferences"
  "$pilot" cdp owner "$cdp" | jq -e '.owner == null' >/dev/null
  if ! "$pilot" cdp launch "$cdp" --profile "$profile" about:blank |
      jq -e --arg profile "$profile" '.ok == true and .reused == false and .profile == $profile' >/dev/null; then
    cleanup_failed=1
    return 1
  fi
  active_profile="$profile"
  active_pid="$("$pilot" cdp owner "$cdp" | jq -er --arg profile "$profile" 'select(.owner.profile == $profile) | .owner.pid')"
}
snapshot() {
  curl --noproxy '*' --max-time 3 -fsS "http://127.0.0.1:$status_port/status" |
    jq '[.ifaces[]|{name,down_bytes}]' > "$1"
}
delta() {
  jq -cn --slurpfile before "$1" --slurpfile after "$2" \
    '[range(0;2) as $i | {name:$after[0][$i].name,down_bytes:($after[0][$i].down_bytes-$before[0][$i].down_bytes)}]'
}
run_case() {
  local name="$1" enabled="$2" proxy="$3" url="$4" log="$5" insecure="$6"
  start_browser "$name" "$enabled" "$proxy"
  snapshot "$work/$name-before.json"
  : > "$log"
  local timing
  timing="$(node "$root/tests/browser_parallel/cdp_driver.mjs" "$cdp" "$url" \
    "$work/download-$name" "$work/expected.bin" "$filename" "$insecure")"
  snapshot "$work/$name-after.json"
  local deltas
  deltas="$(delta "$work/$name-before.json" "$work/$name-after.json")"
  local requests ranges sessions
  requests="$(awk '/^range=|^stream_session=/ {n++} END {print n+0}' "$log")"
  ranges="$(awk '/range=bytes=/ {n++} END {print n+0}' "$log")"
  sessions="$(awk '/^session=/ {n++} END {print n+0}' "$log")"
  print -r -- "case=$name $timing requests=$requests ranges=$ranges h2_sessions=$sessions paths=$deltas"
  if [[ "$name" == http1-enabled ]]; then
    (( ranges >= 1 )) || { print -u2 "Chrome did not issue a parallel Range request."; return 1; }
    print -r -- "$deltas" | jq -e 'all(.[]; .down_bytes > 0)' >/dev/null || {
      print -u2 "The logical paths did not both receive data."; return 1;
    }
  fi
  stop_browser
  (( cleanup_failed == 0 ))
}

run_case http1-default false "$filter1" "http://localhost:$http/fixture.bin" "$work/requests.log" false
run_case http1-enabled true "$filter1" "http://localhost:$http/fixture.bin" "$work/requests.log" false
run_case http2-enabled true "$filter2" "https://localhost:$h2/fixture.bin" "$work/h2-requests.log" true
print -r -- "All output hashes matched; the paths are logical loopback fixtures, not physical lines."
