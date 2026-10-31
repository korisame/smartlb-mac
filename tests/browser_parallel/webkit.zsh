#!/bin/zsh
# Isolated custom WebKit response observation -> verified SmartLB download.
set -euo pipefail
umask 077
root="${0:A:h:h:h}"
daemon="${SMARTLB_DAEMON:-$root/rust/target/release/smartlbd-rust}"
[[ "$(uname -s)" == Darwin ]] || { print -u2 'This diagnostic requires macOS.'; exit 2; }
for tool in rustc swiftc curl jq lsof; do
  (( $+commands[$tool] )) || { print -u2 "Missing required tool: $tool"; exit 2; }
done
[[ -x "$daemon" ]] || { print -u2 'Build the release daemon or set SMARTLB_DAEMON.'; exit 2; }
work="$(mktemp -d "${TMPDIR:-/tmp}/smartlb-webkit-test-XXXXXXXX")"
fixture_pid=
engine_pid=
cleanup() {
  trap - EXIT INT TERM
  local child
  for child in "$engine_pid" "$fixture_pid"; do
    if [[ -n "$child" ]] && ps -p "$child" -o ppid= | awk -v parent="$$" '$1 == parent {found=1} END {exit !found}'; then
      kill -TERM "$child" 2>/dev/null || true
    fi
  done
  for child in "$engine_pid" "$fixture_pid"; do
    [[ -z "$child" ]] || wait "$child" 2>/dev/null || true
  done
  rm -r "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
rustc --edition 2024 -O "$root/tests/browser_parallel/http1_fixture.rs" -o "$work/SmartLB-WebKit-Fixture"
swiftc -O "$root/tests/browser_parallel/webkit_observer.swift" -o "$work/SmartLB-WebKit-Observer"
: > "$work/ports"
"$work/SmartLB-WebKit-Fixture" "$work" smartlb-webkit-fixture.bin > "$work/ports" 2> "$work/fixture.log" &
fixture_pid=$!
for _ in {1..100}; do [[ -s "$work/ports" ]] && break; sleep 0.1; done
read -r http socks status_port unused1 unused2 idx < "$work/ports"
[[ -n "$idx" ]]
for port in "$socks" "$status_port"; do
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
      jq -e '(.ifaces | length) == 2 and ([.ifaces[].ipv4_health] | all(. == "active"))' >/dev/null &&
      lsof -nP -a -p "$engine_pid" -iTCP:"$status_port" -sTCP:LISTEN >/dev/null 2>&1; then
    ready=true; break
  fi
  sleep 0.1
done
[[ "$ready" == true ]] || { print -u2 'Isolated engine did not become ready.'; exit 1; }
url="http://127.0.0.1:$http/fixture.bin"
"$work/SmartLB-WebKit-Observer" "$root/tests/browser_parallel/webkit_extension" "$url" > "$work/observation.json"
jq -e --arg url "$url" '.url == $url and .etag == "\"smartlb-fixture-v1\"" and .length == 12582912 and .event_ms >= 0' "$work/observation.json" >/dev/null
etag="$(jq -r '.etag' "$work/observation.json")"
length="$(jq -r '.length' "$work/observation.json")"
candidate="$work/candidate.bin"
jq -n --arg url "$url" --arg output "$candidate" --arg etag "$etag" --argjson length "$length" \
  '{url:$url,output:$output,streams:8,expected_representation:{etag:$etag,length:$length}}' > "$work/request.json"
token="$(<"$work/engine/api-token")"
http_status="$(curl --noproxy '*' --max-time 5 -sS -o "$work/start.json" -w '%{http_code}' \
  -H "Authorization: Bearer $token" -H 'Content-Type: application/json' --data-binary "@$work/request.json" \
  "http://127.0.0.1:$status_port/verified-downloads")"
[[ "$http_status" == 202 ]] || { print -u2 'Verified download endpoint rejected the test.'; exit 1; }
job="$(jq -er '.id' "$work/start.json")"
[[ "$job" =~ '^[A-Za-z0-9-]+$' ]]
done_state=
for _ in {1..450}; do
  curl --noproxy '*' --max-time 2 -fsS -H "Authorization: Bearer $token" \
    "http://127.0.0.1:$status_port/downloads/$job" > "$work/job.json"
  done_state="$(jq -r '.state' "$work/job.json")"
  [[ "$done_state" == completed || "$done_state" == failed || "$done_state" == cancelled ]] && break
  sleep 0.1
done
[[ "$done_state" == completed ]] || { print -u2 'Verified candidate did not complete.'; exit 1; }
cmp -s "$work/expected.bin" "$candidate"
jq -e '.transfer_mode == "parallel_ranges" and ([.per_interface[] | select(.completed_bytes > 0)] | length) >= 2' "$work/job.json" >/dev/null
jq -n --slurpfile observed "$work/observation.json" --slurpfile job "$work/job.json" \
  '{fixture_event_ms:$observed[0].event_ms, state:$job[0].state, transfer_mode:$job[0].transfer_mode,
    active_logical_paths:([$job[0].per_interface[] | select(.completed_bytes > 0)] | length), exact_payload:true}'
