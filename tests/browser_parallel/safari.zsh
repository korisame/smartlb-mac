#!/bin/zsh
# An opt-in, loopback-only Safari discovery and parallel-download diagnostic.
set -euo pipefail
umask 077
root="${0:A:h:h:h}"
daemon="${SMARTLB_DAEMON:-$root/rust/target/release/smartlbd-rust}"
downloader="${SMARTLB_DOWNLOADER:-$root/rust/target/release/smartlb-dl-rust}"
[[ "$(uname -s)" == Darwin ]] || { print -u2 'This diagnostic requires macOS.'; exit 2; }
for tool in rustc swiftc safaridriver uuidgen curl jq lsof rg; do
  (( $+commands[$tool] )) || { print -u2 "Missing required tool: $tool"; exit 2; }
done
[[ -x "$daemon" && -x "$downloader" ]] || {
  print -u2 'Build the release daemon and downloader, or set SMARTLB_DAEMON and SMARTLB_DOWNLOADER.'; exit 2;
}
if ps -Ao comm | rg -q '(^|/)safaridriver$'; then
  print -u2 'Another Safari WebDriver process exists; it has not been touched.'; exit 2
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/smartlb-safari-XXXXXXXX")"
test_id="$(uuidgen | tr -d '-' | cut -c 1-12)"
filename="${work:t}-$test_id.bin"
final="$HOME/Downloads/$filename"
partial="$final.download"
fixture_pid=
driver_pid=
navigation_pid=
engine_pid=
candidate_pid=
session=
driver_port=
completed=false
download_started=false
owns_fixture=false
zmodload zsh/datetime
zmodload zsh/mathfunc

driver_listener_ready() {
  kill -0 "$driver_pid" 2>/dev/null || return 1
  local owner command
  owner="$(lsof -t -nP -iTCP:"$driver_port" -sTCP:LISTEN 2>/dev/null | sort -u)"
  [[ "$owner" == <-> ]] || return 1
  command="$(ps -p "$owner" -o comm= 2>/dev/null)"
  # Safari's own XPC HTTP service, not the safaridriver parent, owns the
  # listening socket. The random port was checked unused before launch.
  [[ "$command" == */com.apple.WebDriver.HTTPService ]]
}

cleanup() {
  trap - EXIT INT TERM
  # If another part of the test fails, allow the synthetic Safari download to
  # finish before ending its session or server. This avoids creating a failed
  # download entry merely because the candidate or detector failed.
  if [[ "$owns_fixture" == true && "$download_started" == true && "$completed" != true ]]; then
    for _ in {1..300}; do
      if [[ -f "$final" ]] && cmp -s "$work/expected.bin" "$final"; then
        completed=true
        break
      fi
      sleep 0.1
    done
  fi
  if [[ -n "$session" ]]; then
    curl --noproxy '*' --max-time 3 -s -X DELETE "http://127.0.0.1:$driver_port/session/$session" >/dev/null 2>&1 || true
  fi
  local child
  for child in "$candidate_pid" "$navigation_pid" "$driver_pid" "$engine_pid" "$fixture_pid"; do
    if [[ -n "$child" ]] && ps -p "$child" -o ppid= | awk -v parent="$$" '$1 == parent {found=1} END {exit !found}'; then
      kill -TERM "$child" 2>/dev/null || true
    fi
  done
  for child in "$candidate_pid" "$navigation_pid" "$driver_pid" "$engine_pid" "$fixture_pid"; do
    [[ -z "$child" ]] || wait "$child" 2>/dev/null || true
  done
  if [[ "$completed" == true && -f "$final" ]] && cmp -s "$work/expected.bin" "$final"; then
    rm "$final"
  elif [[ -e "$final" ]]; then
    print -u2 "Unverified fixture output retained: $final"
    completed=false
  fi
  if [[ -e "$partial" ]]; then
    print -u2 "Safari partial fixture retained: $partial"
    completed=false
  fi
  if [[ "$download_started" == true && "$completed" != true ]]; then
    # Safari can write its failure bundle after its connection closes. Keep
    # the uniquely named fixture and logs for inspection rather than removing
    # an in-progress browser-owned file or touching other download entries.
    print -u2 "Safari fixture did not complete; test files retained: $work"
    print -u2 "A Safari download entry may remain for: $filename"
  else
    rm -r "$work"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
[[ ! -e "$final" && ! -e "$partial" ]] || { print -u2 'Fixture filename already exists.'; exit 2; }
owns_fixture=true
swiftc -O "$root/tests/browser_parallel/safari_inspect.swift" -o "$work/SmartLB-Safari-Inspect"
"$work/SmartLB-Safari-Inspect" "$HOME/Library/Safari/Downloads.plist" "$filename" >/dev/null || {
  print -u2 'Safari download history is unavailable to this process.'; exit 2;
}
rustc --edition 2024 -O "$root/tests/browser_parallel/http1_fixture.rs" -o "$work/SmartLB-Safari-Fixture"
: > "$work/ports"
"$work/SmartLB-Safari-Fixture" "$work" "$filename" > "$work/ports" 2> "$work/fixture.log" &
fixture_pid=$!
for _ in {1..100}; do [[ -s "$work/ports" ]] && break; sleep 0.1; done
read -r http socks status_port driver_port unused idx < "$work/ports"
[[ -n "$idx" ]]
for port in "$socks" "$status_port" "$driver_port"; do
  if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    print -u2 'A test port is already owned; no existing listener was touched.'; exit 2
  fi
done
jq -n --argjson idx "$idx" \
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
    if lsof -nP -a -p "$engine_pid" -iTCP:"$status_port" -sTCP:LISTEN >/dev/null 2>&1; then ready=true; break; fi
  fi
  sleep 0.1
done
[[ "$ready" == true ]]
safaridriver --port "$driver_port" > "$work/driver.log" 2>&1 &
driver_pid=$!
for _ in {1..100}; do
  if curl --noproxy '*' --max-time 1 -fsS "http://127.0.0.1:$driver_port/status" >/dev/null 2>&1 &&
      driver_listener_ready; then break; fi
  kill -0 "$driver_pid" 2>/dev/null || { print -u2 'Safari driver exited.'; exit 1; }
  sleep 0.1
done
if ! driver_listener_ready; then
  print -u2 'Could not verify ownership of the Safari test listener.'; exit 1
fi
new_session="$(curl --noproxy '*' --max-time 15 -fsS -X POST -H 'Content-Type: application/json' \
  --data '{"capabilities":{"alwaysMatch":{"browserName":"Safari"}}}' \
  "http://127.0.0.1:$driver_port/session" | jq -er '.value.sessionId')"
[[ "$new_session" =~ '^[A-Za-z0-9-]+$' ]]
session="$new_session"
payload="$(jq -cn --arg url "http://127.0.0.1:$http/fixture.bin" '{url:$url}')"
download_started=true
typeset -F began=$EPOCHREALTIME
curl --noproxy '*' --max-time 30 -fsS -X POST -H 'Content-Type: application/json' \
  --data "$payload" "http://127.0.0.1:$driver_port/session/$session/url" > "$work/navigation.json" 2> "$work/navigation.err" &
navigation_pid=$!
history_captured=false
candidate_verified=false
candidate="$work/candidate.bin"
for attempt in {1..400}; do
  if [[ "$history_captured" == false ]] && (( attempt % 10 == 0 )); then
    found="$("$work/SmartLB-Safari-Inspect" "$HOME/Library/Safari/Downloads.plist" "$filename" 2>/dev/null || true)"
    if [[ -n "$found" && "$found" != '[]' ]]; then
      observed_url="$(print -r -- "$found" | jq -er 'select(length == 1) | .[0].localURLs[0]')"
      [[ "$observed_url" == "http://127.0.0.1:$http/fixture.bin" ]]
      print -r -- "fixture_detected_ms=$(( int((EPOCHREALTIME-began)*1000) ))"
      history_captured=true
      "$downloader" --url "$observed_url" --out "$candidate" --streams 8 \
        --api "http://127.0.0.1:$status_port" --config-dir "$work/engine" --json > "$work/candidate.json" 2> "$work/candidate.err" &
      candidate_pid=$!
    fi
  fi
  if [[ "$candidate_verified" == false && -f "$candidate" ]] && cmp -s "$work/expected.bin" "$candidate"; then
    candidate_verified=true
    print -r -- "fixture_candidate_complete_ms=$(( int((EPOCHREALTIME-began)*1000) ))"
  fi
  if [[ -f "$final" ]] && cmp -s "$work/expected.bin" "$final"; then
    completed=true
    print -r -- "fixture_safari_complete_ms=$(( int((EPOCHREALTIME-began)*1000) ))"
    break
  fi
  sleep 0.1
done
wait "$navigation_pid"
navigation_pid=
if [[ -n "$candidate_pid" ]]; then
  for _ in {1..100}; do
    kill -0 "$candidate_pid" 2>/dev/null || break
    sleep 0.1
  done
  if kill -0 "$candidate_pid" 2>/dev/null; then
    print -u2 'The test candidate did not finish in time.'; exit 1
  fi
  wait "$candidate_pid"
  candidate_pid=
fi
[[ "$completed" == true && "$candidate_verified" == true ]]
jq -s 'last | {state,transfer_mode,per_interface}' "$work/candidate.json"
jq -s -e 'last | .state == "completed" and .transfer_mode == "parallel_ranges" and
  ([.per_interface[] | select(.network_bytes > 0)] | length) >= 2' "$work/candidate.json" >/dev/null
print -r -- 'Both output hashes matched; Safari retained its original download throughout.'
