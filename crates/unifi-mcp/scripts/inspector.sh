#!/usr/bin/env bash
# Run the MCP Inspector CLI against the local test rig and save transcripts.
#   cargo run --example dev_harness -- "$RIG" writes &     # start the rig
#   scripts/inspector.sh "$RIG" docs/inspector
# The tokens are throwaway test tokens signed by the rig's own key; the
# transcripts show "$TOKEN" instead of the value.
set -u
RIG="$1"; OUT="$2"; mkdir -p "$OUT"
URL=$(python3 -c "import json;print(json.load(open('$RIG/rig.json'))['mcp_url'])")
insp() { # name token-file method [args...]
  local name="$1" tok="$2"; shift 2
  local hdr=() shown=""
  if [ "$tok" != "none" ]; then
    hdr=(--header "Authorization: Bearer $(cat "$RIG/$tok.jwt")")
    shown="--header 'Authorization: Bearer \$TOKEN'"
  fi
  {
    echo "\$ npx @modelcontextprotocol/inspector --cli $URL --transport http $shown $*"
    echo
    npx --yes @modelcontextprotocol/inspector --cli "$URL" --transport http ${hdr[@]+"${hdr[@]}"} "$@" 2>&1
    echo "[exit $?]"
  } > "$OUT/$name.txt"
}
insp 01-tools-list-reader reader --method tools/list
insp 02-no-token none --method tools/list
{
  echo "\$ curl -si -X POST $URL -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d '{...initialize...}'"
  echo
  curl -si -X POST "$URL" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'
  echo
  echo
  echo "\$ curl -s ${URL%/mcp}/.well-known/oauth-protected-resource"
  curl -s "${URL%/mcp}/.well-known/oauth-protected-resource"
  echo
} > "$OUT/02b-no-token-401-and-discovery.txt"
insp 03-api-status reader --method tools/call --tool-name unifi_execute --tool-arg operation=status --tool-arg 'arguments={}'
insp 04-list-hosts reader --method tools/call --tool-name unifi_execute --tool-arg operation=hosts --tool-arg 'arguments={}'
insp 05-list-sites reader --method tools/call --tool-name unifi_execute --tool-arg operation=sites --tool-arg 'arguments={}'
insp 06-clients-ambiguous reader --method tools/call --tool-name unifi_execute --tool-arg operation=clients --tool-arg 'arguments={}'
insp 07-clients-a1 reader --method tools/call --tool-name unifi_execute --tool-arg operation=clients --tool-arg 'arguments={"host_id": "console-a", "site_id": "site-a1"}'
insp 08-networks-no-passphrase reader --method tools/call --tool-name unifi_execute --tool-arg operation=networks --tool-arg 'arguments={"host_id": "console-a", "site_id": "site-a1"}'
insp 09-firewall-bindings reader --method tools/call --tool-name unifi_execute --tool-arg operation=firewall_policies --tool-arg 'arguments={"host_id": "console-a", "site_id": "site-a1", "bindings_only": true}'
insp 10-dhcp reader --method tools/call --tool-name unifi_execute --tool-arg operation=dhcp --tool-arg 'arguments={"host_id": "console-b", "site_id": "site-b2"}'
insp 11-restart-refused-reader reader --method tools/call --tool-name unifi_change --tool-arg operation=restart_device --tool-arg 'arguments={"host_id": "console-a", "site_id": "site-a1", "mac": "02:00:41:31:00:01", "confirm": true}'
insp 12-restart-dry-run-writer writer --method tools/call --tool-name unifi_change --tool-arg operation=restart_device --tool-arg 'arguments={"host_id": "console-a", "site_id": "site-a1", "mac": "02:00:41:31:00:01", "dry_run": true}'
insp 13-restart-needs-confirm writer --method tools/call --tool-name unifi_change --tool-arg operation=restart_device --tool-arg 'arguments={"host_id": "console-a", "site_id": "site-a1", "mac": "02:00:41:31:00:01"}'
insp 14-binding-dry-run-admin admin --method tools/call --tool-name unifi_change --tool-arg operation=firewall_binding_add --tool-arg 'arguments={"host_id": "console-a", "site_id": "site-a1", "client_ip": "10.99.20.10", "server_ip": "10.99.10.12", "ports": [22, 4310], "dry_run": true}'
insp 15-binding-remove-non-bind admin --method tools/call --tool-name unifi_change --tool-arg operation=firewall_binding_remove --tool-arg 'arguments={"host_id": "console-a", "site_id": "site-a1", "label": "A1 blocked from Gateway admin", "confirm": true}'
echo "transcripts in $OUT"
