# SNMPv3, IPFIX and syslog

Three telemetry sources leave a UniFi site: SNMP polling of devices, IPFIX flow
export from the gateway, and remote syslog. All three are controller settings,
changed through the legacy settings API. The toolkit converges each one on the
values in your config file.

Every command is a dry run until you add `--apply`, prints the exact change, and
prints its rollback command. Running a command twice changes nothing the second
time.

## Prerequisites

1. The monitoring zone and network exist (`unifi-monitoring prepare`).
2. The collectors are on the monitoring VLAN and `collector.ipfix` and
   `collector.syslog` in the config point at them.
3. The bindings are in place (`bind sync --apply`), see
   [firewall-model.md](firewall-model.md).

## SNMPv3 with v2c off

```sh
export UNIFI_SNMP_V3_PASSPHRASE_FILE=~/.config/unifi-monitoring/snmp-passphrase
unifi-monitoring settings snmpv3            # dry run
unifi-monitoring settings snmpv3 --apply
```

What it sets on the `snmp` setting:

| Field        | Value                                                 |
| ------------ | ----------------------------------------------------- |
| `enabledV3`  | `true`                                                |
| `enabled`    | `false`: the v2c community is turned off, not deleted |
| `username`   | `snmp.username` from the config                       |
| `x_password` | the passphrase, only when the variable or file is set |

Notes:

- UniFi keeps **one passphrase** for the v3 user. In the deployment this came
  from it served SHA authentication and AES privacy (authPriv), so give the
  poller the same passphrase for both.
- Generate a long random passphrase, store it in a secret store or a mode 600
  file, and give the poller read-only access to it. The toolkit reads it from
  `UNIFI_SNMP_V3_PASSPHRASE` or the file named by
  `UNIFI_SNMP_V3_PASSPHRASE_FILE`, sends it to the controller and never prints
  it. The change list shows `<redacted>`.
- Omit the passphrase variable to change only the switches and leave the stored
  passphrase alone.
- The field names `username` and `x_password` follow the controller's
  conventions but were **not exercised** by the deployment this was extracted
  from (it set the credentials in the UI). Run `settings snmpv3` as a dry run
  first: it prints a note for any field that is absent from your controller's
  `snmp` setting.
- Open `UDP 161` from the poller to each device with a binding.
- Rollback: `settings set snmp enabledV3=false enabled=true --apply`. The
  command is printed for you; a secret that was changed is reported as something
  to restore from your own backup.

## IPFIX export

```sh
unifi-monitoring settings ipfix            # dry run
unifi-monitoring settings ipfix --apply
```

On the `netflow` setting:

| Field              | Value                                                                                                      |
| ------------------ | ---------------------------------------------------------------------------------------------------------- |
| `enabled`          | `true`                                                                                                     |
| `version`          | `10`, which is IPFIX                                                                                       |
| `server`, `port`   | `collector.ipfix.host` and `.port` (default 2055)                                                          |
| `refresh_rate`     | `netflow.refreshRate`, only when set                                                                       |
| `export_frequency` | `netflow.exportFrequency`, only when set                                                                   |
| `network_ids`      | the networks named in `netflow.networkNames`, or every LAN ("corporate") network except the monitoring one |

`network_ids` are the controller's own network ids, which differ from the
Integration API ids; the command resolves them through the legacy network list.
VPN networks are left out by default. Flows from the monitoring network itself
are excluded on purpose: the collector does not need to watch itself.

Allow `UDP 2055` from the gateway to the collector with a binding.

## Remote syslog and the `this_controller` gotcha

```sh
unifi-monitoring settings syslog            # dry run
unifi-monitoring settings syslog --apply
```

On the `rsyslogd` setting:

| Field             | Value                               |
| ----------------- | ----------------------------------- |
| `enabled`         | `true`                              |
| `ip`, `port`      | `collector.syslog.host` and `.port` |
| `this_controller` | `false`                             |

**`this_controller` must be `false`.** With it `true`, devices log to the UniFi
controller and ignore the destination address, so the collector never receives a
packet even though every other setting looks right. In the deployment this came
from, the collector was listening, the pipeline was proven end to end with a
synthetic line, packet capture on the collector saw zero packets, and toggling
`log_all_contents` and force-provisioning a switch changed nothing. Setting
`this_controller` to `false` fixed it. `P2-syslog` fails while it is `true`.

What reaches syslog:

- Only **rules with logging enabled** produce firewall log lines. Managed
  bindings are created with logging on; the gateway's other policies are not
  changed by this toolkit, so turn logging on for the block rules you want to
  see.
- Devices send their own syslog, so each source outside the monitoring zone
  needs a binding to `UDP 514` on the collector.
- Syslog carries client names and destinations. Keep the collector on the
  monitoring VLAN and keep retention bounded.

## TCP established timeout

```sh
unifi-monitoring settings tcp-timeout --apply
```

Sets `usg.tcp_established_timeout` to `expect.tcpEstablishedTimeout` (default
86400 seconds). The deployment this came from raised the timeout so that
long-lived, mostly idle connections, such as a collector holding a streaming
connection open, are not expired by the gateway's connection tracking and then
dropped by the system "Block Invalid Traffic" policy as invalid. Treat the exact
mechanism as firmware-dependent: the check exists so you notice if the value
drifts. Set `expect.tcpEstablishedTimeout` to `null` in the config to stop
checking it.

## Checking the result

```sh
unifi-monitoring check
```

`P2-snmp-v3`, `P2-ipfix`, `P2-syslog` and `X-tcp-timeout` report PASS when the
settings match. They show that the controller is configured, not that packets
arrive: also confirm on the collector that flows and log lines are received.
After a firmware upgrade, rerun `check` and the three dry runs.
