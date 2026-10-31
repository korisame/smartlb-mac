#!/bin/zsh
# Check response-header rule support in an isolated, nonpersistent WKWebView.
set -euo pipefail
umask 077
root="${0:A:h:h:h}"
[[ "$(uname -s)" == Darwin ]] || { print -u2 'This diagnostic requires macOS.'; exit 2; }
for tool in rustc swiftc jq; do
  (( $+commands[$tool] )) || { print -u2 "Missing required tool: $tool"; exit 2; }
done
work="$(mktemp -d "${TMPDIR:-/tmp}/smartlb-dnr-test-XXXXXXXX")"
fixture_pid=
cleanup() {
  trap - EXIT INT TERM
  if [[ -n "$fixture_pid" ]] && ps -p "$fixture_pid" -o ppid= | awk -v parent="$$" '$1 == parent {found=1} END {exit !found}'; then
    kill -TERM "$fixture_pid" 2>/dev/null || true
    wait "$fixture_pid" 2>/dev/null || true
  fi
  rm -r "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
rustc --edition 2024 -O "$root/tests/browser_parallel/dnr_fixture.rs" -o "$work/SmartLB-DNR-Fixture"
swiftc -O "$root/tests/browser_parallel/dnr_observer.swift" -o "$work/SmartLB-DNR-Observer"
"$work/SmartLB-DNR-Fixture" > "$work/requests" 2> "$work/port" &
fixture_pid=$!
for _ in {1..100}; do [[ -s "$work/port" ]] && break; sleep 0.1; done
port="$(<"$work/port")"
[[ "$port" =~ '^[0-9]+$' ]] || { print -u2 'Fixture did not report a valid port.'; exit 1; }
base="http://127.0.0.1:$port"
for mode in baseline response_header; do
  mkdir "$work/$mode"
  jq -n '{manifest_version:2,name:"SmartLB isolated DNR fixture",description:"Isolated loopback declarative rule diagnostic",version:"1.0",permissions:["declarativeNetRequestWithHostAccess","nativeMessaging","http://127.0.0.1/*"],background:{scripts:["background.js"],persistent:true}}' > "$work/$mode/manifest.json"
  jq -n --arg base "$base" --arg mode "$mode" '
    ["file", "page"] | to_entries | map({id:(.key+1),priority:1,
      action:{type:"redirect",redirect:{url:($base+"/gateway")}},
      condition:({urlFilter:("/"+.value),resourceTypes:["main_frame"]} +
        (if $mode == "response_header" then {responseHeaders:[{header:"content-disposition",values:["attachment*"]}]} else {} end))})' > "$work/$mode/rules.json"
  rules="$(<"$work/$mode/rules.json")"
  cat > "$work/$mode/background.js" <<EOF
function report(message) { browser.runtime.sendNativeMessage("smartlb-fixture", message).catch(() => {}); }
browser.declarativeNetRequest.updateDynamicRules({removeRuleIds:[1,2],addRules:$rules})
  .then(() => browser.declarativeNetRequest.getDynamicRules())
  .then(installed => report({kind:"ready",installed}))
  .catch(error => report({kind:"unsupported",error:String(error)}));
EOF
  "$work/SmartLB-DNR-Observer" "$work/$mode" "$base" > "$work/$mode/result.json"
  if [[ "$mode" == baseline ]]; then
    cp "$work/requests" "$work/$mode/requests"
  else
    baseline_lines="$(wc -l < "$work/baseline/requests" | tr -d ' ')"
    tail -n "+$((baseline_lines + 1))" "$work/requests" > "$work/$mode/requests"
  fi
done
jq -e '.rule_accepted == true and .file_result == "/gateway" and .page_result == "/gateway" and .extension_errors == [] and (.installed | length) == 2' "$work/baseline/result.json" > /dev/null || {
  print -u2 'The control rule failed; the result cannot establish response-header support.'
  cat "$work/baseline/result.json" >&2
  cat "$work/requests" >&2
  exit 1
}
jq -n --slurpfile baseline "$work/baseline/result.json" --slurpfile header "$work/response_header/result.json" \
  --rawfile requests "$work/response_header/requests" '
  ($header[0]) as $result |
  ($requests | split("\n") | map(select(length > 0))) as $paths |
  {control_redirects_both:true,rule_accepted:$result.rule_accepted,
    condition_retained:(($result.installed // []) | length == 2 and all(.[]; .condition.responseHeaders == [{header:"content-disposition",values:["attachment*"]}])),
    file_result:$result.file_result,page_result:$result.page_result,fixture_requests:$paths,
    classification:(if $result.rule_accepted == false then "rejected"
      elif $result.rule_accepted == true and $result.extension_errors == [] and
           ($result.installed | length == 2 and all(.[]; .condition.responseHeaders == [{header:"content-disposition",values:["attachment*"]}])) and
           $result.file_result == "/gateway" and $result.page_result == "/page" and
           ($paths | index("/file") != null and index("/page") != null) then "supported"
      elif $result.rule_accepted == true and $result.extension_errors == [] and
           ($result.installed | length == 2 and all(.[]; .condition.responseHeaders == [{header:"content-disposition",values:["attachment*"]}])) and
           $result.file_result == "/gateway" and $result.page_result == "/gateway" and
           ($paths | index("/file") == null and index("/page") == null) then "condition_ignored"
      else "unconfirmed" end)}' > "$work/result.json"
cat "$work/result.json"
jq -e '.classification != "unconfirmed"' "$work/result.json" >/dev/null
