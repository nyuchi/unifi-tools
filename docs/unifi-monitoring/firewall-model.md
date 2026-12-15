# Firewall model

The monitoring network is the quietest corner of the site. Monitored networks
can never open connections into it by accident; they can only reach it through
explicit, named, one-way bindings.

## Convention

| Item       | Convention                                                          |
| ---------- | ------------------------------------------------------------------- |
| Zone       | One firewall zone, named by `monitoring.zoneName`                   |
| Network    | One network in that zone, `monitoring.networkName`, on its own VLAN |
| Addressing | A dedicated subnet (`monitoring.subnet`); collectors live here      |
| Gateway    | The gateway owns the first address of the subnet; DHCP is optional  |
| Bindings   | Policies named `<prefix><src> -> <dst>:<ports>/<proto>`             |

The documentation examples use VLAN 30 and `192.0.2.0/24` for the monitoring
network, `198.51.100.0/24` for an ordinary LAN and `203.0.113.0/24` for a second
one. Substitute your own in the config file.

## The rule

> Nothing reaches the monitoring zone except managed bindings.

In practice:

1. Every other zone to the monitoring zone is blocked by default.
2. A binding is the only way through. It is one ALLOW policy between exact
   addresses and exact ports, in one direction, with return traffic allowed so
   replies work.
3. Bindings are the only objects this toolkit creates, and the only allow rules
   the checks accept into or out of the zone.

## What the gateway creates for you

Creating a zone and a network in the UniFi UI makes the gateway add
system-defined policies (shown with origin `SYSTEM_DEFINED` in the API). In the
deployment this toolkit came from they were:

| From             | To             | Action | Purpose                     |
| ---------------- | -------------- | ------ | --------------------------- |
| every other zone | Monitoring     | BLOCK  | The isolation default       |
| Monitoring       | internal zones | BLOCK  | Collectors cannot reach out |
| Monitoring       | External       | ALLOW  | Package updates, time, DNS  |
| Monitoring       | Gateway        | ALLOW  | DNS and the gateway itself  |
| Gateway          | Monitoring     | ALLOW  | The gateway's own telemetry |

Check yours with `unifi-monitoring bind verify` and the Policy Table in the UI;
firmware versions differ. Because the gateway's own traffic into the zone is
already allowed by the system policy, a binding from the gateway address is belt
and braces, but it keeps the intent explicit and survives a firmware that
changes the system policy.

## Creating the zone and network (one time, in the UI)

The toolkit does not create the zone or the network: the payloads vary between
Network versions and it is a once-per-site step. `prepare` tells you what is
missing.

1. Settings, Security, Zones: create the zone named `monitoring.zoneName`.
2. Settings, Networks: create the network with the VLAN id and subnet from the
   config, management by the gateway, and assign it to the zone.
3. Run `unifi-monitoring check`: `P0-zones-unique`, `P1-vlan` and `P1-zone`
   should pass, and `P1-isolation` passes because no allow rule exists yet.
4. Attach your collector hosts to the VLAN.

## Bindings

A binding connects one source address to one destination address and port list.
Exactly one end must be inside the monitoring zone.

```sh
# a collector polls a switch over SNMP
unifi-monitoring bind add 192.0.2.10 198.51.100.20 161 --proto udp --apply
# a host pushes metrics into the collector
unifi-monitoring bind add 203.0.113.20 192.0.2.10 19999 --apply
```

Properties, enforced by the code:

- **Name**: `<prefix><src> -> <dst>:<ports>/<proto>` or `<prefix><label>`.
- **One-way ALLOW** with `allowReturnTraffic` true. The gateway derives a
  `(Return)` twin policy; it is removed with its parent.
- **Logging on**, so blocked and allowed events can reach syslog.
- **Idempotent**: adding a binding that already exists changes nothing.
- **Zones from networks**: the zone of each end is the zone of the network that
  contains the address.
- **Prefix only**: `remove` refuses to delete anything without the prefix.

Typical bindings for the three telemetry sources are in the example config:

| Source     | Direction                   | Port      |
| ---------- | --------------------------- | --------- |
| SNMP poll  | collector to each device    | UDP 161   |
| IPFIX      | gateway to flow collector   | UDP 2055  |
| Syslog     | each device to log receiver | UDP 514   |
| Agent push | monitored host to collector | TCP 19999 |

With remote syslog every device that logs sends its own packets, so each device
outside the monitoring zone that should log needs a binding of its own (or the
gateway system policy has to cover it). Add them to `bindings` in the config and
run `bind sync`.

## Verifying

```sh
unifi-monitoring bind verify    # unmanaged allows, disabled or unlogged bindings,
                                # configured bindings that are missing
unifi-monitoring check --strict # the full acceptance set
```

`bind sync` only ever adds. A managed binding that is live but no longer in the
config is reported as a note; remove it deliberately with `bind remove`.
