# UniFi API notes

Facts learned while building this toolkit. They describe one deployment (a
gateway with zone-based firewall, Network 11.x, Integration API) and are marked
where they were inferred rather than observed. Firmware changes things: treat
this as a starting point and verify on your console.

## Two APIs

| API             | Used for                                                                   | Shape                                     |
| --------------- | -------------------------------------------------------------------------- | ----------------------------------------- |
| Integration API | zones, firewall policies, networks, sites                                  | `integration/v1/...`, official, key based |
| Legacy API      | controller settings (SNMP, NetFlow, syslog, timeouts), legacy network list | `api/s/<site>/rest/...`                   |

Both accept the same `X-API-KEY` header. The Integration API is the supported
route for firewall objects; the settings that monitoring needs are only
reachable through the legacy API on the firmware tested.

## Cloud connector or local

| Mode  | Base URL                                                           | Notes                                                                                                         |
| ----- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------- |
| cloud | `https://api.ui.com/v1/connector/consoles/<consoleId>/network/...` | Works from anywhere. Console ids come from `GET https://api.ui.com/v1/hosts`. Slower; apply a client timeout. |
| local | `https://<console>/proxy/network/...`                              | Direct. Keys are created on the console. Use a reachable address and a trusted certificate.                   |

The cloud connector served both the Integration API and the legacy settings API
in the tested deployment. For local mode, the Integration API with a key is
documented by Ubiquiti; whether the legacy `rest/setting` calls accept a key
locally on your firmware was **not tested** here.

A key can see several consoles: select one with `unifi.consoleId` or
`unifi.consoleName`, never by taking the first in the list.

## Endpoints used

| Method | Path (under the site root)        | Returns                                                   |
| ------ | --------------------------------- | --------------------------------------------------------- |
| GET    | `/sites` (under `integration/v1`) | `{data: [{id, name}]}`                                    |
| GET    | `/firewall/zones`                 | `{data: [{id, name, ...}]}`                               |
| GET    | `/firewall/policies?offset=N`     | paged policies, 200 per page                              |
| POST   | `/firewall/policies`              | create one policy, 201 with the object                    |
| DELETE | `/firewall/policies/{id}`         | delete; derived `(Return)` twin goes too                  |
| GET    | `/networks`                       | list with `id`, `name`, `zoneId`, `vlanId`                |
| GET    | `/networks/{id}`                  | adds `ipv4Configuration.hostIpAddress` and `prefixLength` |
| GET    | legacy `rest/setting`             | `{data: [{_id, key, ...}]}`, one per key                  |
| PUT    | legacy `rest/setting/<key>/<_id>` | replace the object, send it whole                         |
| GET    | legacy `rest/networkconf`         | legacy network objects with `_id`, `purpose`              |

Notes:

- **Paging**: send `limit=200` and walk `offset`. A page shorter than the limit
  is the last one.
- **List versus detail**: the network list does not carry addressing; the
  per-network GET does. Zone resolution needs the detail.
- **Settings objects are whole**: read, merge your fields, PUT the full object.
- **Two id spaces**: Integration API ids are UUIDs; legacy objects use `_id`.
  `netflow.network_ids` takes legacy ids.

## Zone-based firewall policy shape

The managed binding, as sent to `POST /firewall/policies`:

```json
{
  "name": "mon: 198.51.100.1 -> 192.0.2.10:2055/udp",
  "description": "managed: monitoring binding (unifi-monitoring)",
  "enabled": true,
  "loggingEnabled": true,
  "action": { "type": "ALLOW", "allowReturnTraffic": true },
  "source": {
    "zoneId": "<zone id>",
    "trafficFilter": {
      "type": "IP_ADDRESS",
      "ipAddressFilter": {
        "type": "IP_ADDRESSES",
        "matchOpposite": false,
        "items": [{ "type": "IP_ADDRESS", "value": "198.51.100.1" }]
      }
    }
  },
  "destination": {
    "zoneId": "<zone id>",
    "trafficFilter": {
      "type": "IP_ADDRESS",
      "ipAddressFilter": { "type": "IP_ADDRESSES", "matchOpposite": false,
        "items": [{ "type": "IP_ADDRESS", "value": "192.0.2.10" }] },
      "portFilter": {
        "type": "PORTS",
        "matchOpposite": false,
        "items": [{ "type": "PORT_NUMBER", "value": 2055 }]
      }
    }
  },
  "ipProtocolScope": {
    "ipVersion": "IPV4",
    "protocolFilter": {
      "type": "NAMED_PROTOCOL",
      "matchOpposite": false,
      "protocol": { "name": "UDP" }
    }
  }
}
```

- The protocol filter for both TCP and UDP is
  `{"type": "PRESET", "preset": {"name": "TCP_UDP"}}`.
- Policies the gateway creates itself carry `metadata.origin` of
  `SYSTEM_DEFINED`. Never edit or count them as user rules.
- With `allowReturnTraffic` true the gateway adds a derived policy named like
  the parent with `(Return)` appended.
- Zone ids come from the zone attached to the network that owns the address.

## Gotchas

- **Duplicate zone names are possible.** A gateway can hold two zones with the
  same name, only one attached to a network. Resolving a zone by name put a
  binding on the unused zone, where it did nothing. The toolkit refuses to run
  on duplicates and resolves zones through networks.
- **Deleting a zone's policies**: deleting a policy deletes its derived return
  twin; no separate delete is needed.
- **Traffic flows show only blocked flows.** The traffic flows API reported
  blocked traffic only, not allowed flows. For allowed traffic use IPFIX.
- **Only rules with logging enabled reach syslog.** A block rule without
  `loggingEnabled` is silent in the log stream.
- **`this_controller` hides syslog**: see
  [snmpv3-ipfix-syslog.md](snmpv3-ipfix-syslog.md).
- **A syslog test line is not proof.** A synthetic line sent to the collector
  proves the receiver, not the gateway. Capture on the collector and look for
  real device packets.
- **TCP established timeout and "Block Invalid Traffic".** The gateway's system
  policy of that name drops packets its connection tracker calls invalid.
  Raising `tcp_established_timeout` was part of the deployment's fix for
  long-lived idle connections; the precise mechanism was inferred, not
  confirmed.
- **Timing**: settings changes can take a few seconds to provision. Re-read
  before concluding a change failed.
- **Firmware drift**: field names in the legacy settings (`enabledV3`,
  `this_controller`, `network_ids`) are not a stable contract. Pin and retest
  after upgrades; the dry run prints a note when a field is absent.

## Secrets

The API key is sent only as the `X-API-KEY` header and is never logged. The
SNMPv3 passphrase is sent only in the body of the settings PUT. Redaction in
result objects (`<redacted>`) is tested.
