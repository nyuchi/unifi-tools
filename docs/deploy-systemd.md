# Bare binaries under systemd

Static musl binaries are attached to each GitHub release (`unifi-mcp`, `unifi-poller`, `unifi-dashboard`, `unifi-ops`, plus `SHA256SUMS`). Verify the checksum, install them in `/usr/local/bin`, and use the hardened units in `deploy/systemd/`:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin unifi-mcp
sudo install -d -m 0750 /etc/unifi-mcp /etc/unifi-mcp/secrets
sudo cp deploy/systemd/unifi-mcp.env.example /etc/unifi-mcp/unifi-mcp.env      # edit it
sudo install -m 0600 your-api-key-file /etc/unifi-mcp/secrets/unifi-api-key
unifi-ops token new read me   # put the printed line into /etc/unifi-mcp/tokens
sudo cp deploy/systemd/unifi-mcp.service /etc/systemd/system/
sudo systemctl enable --now unifi-mcp
unifi-mcp --check --probe      # reads the config, tests the key with one read-only call
curl -s http://127.0.0.1:4311/healthz
```

The units use `LoadCredential` for the key, `DynamicUser`-free static users (works in unprivileged containers), `ProtectSystem=strict`, an empty capability set and a system-call filter. If one hardening line fails in an unprivileged container, comment out that line and note it.

Roll back by reinstalling the previous binary and `systemctl restart`. Writes off at once: `UNIFI_WRITES_ENABLED=false`.

## API keys

The key file may hold several keys, one `name: key` per line. A key made inside a UniFi Fabric sees only that Fabric, so add one for each:

```sh
unifi-ops keys add office      # asks for the key, tests it, saves it
unifi-ops keys list            # names only
unifi-ops keys remove office
systemctl restart unifi-mcp    # the service reads its own copy of the file, made at start
```

Use `--file` for a key file other than `/etc/unifi-mcp/secrets/unifi-api-key`.

## A console reached directly

A key made inside a console (Network > Settings > Control Plane > Integrations) works only against that console. To use one next to the cloud key, name the console and give it its own settings:

```sh
UNIFI_CONSOLES=office
UNIFI_CONSOLE_OFFICE_URL=https://192.0.2.10
UNIFI_CONSOLE_OFFICE_CERT_SHA256=<SHA-256 of the console certificate>
```

and give the service the key as a second credential (`systemctl edit unifi-mcp`):

```ini
[Service]
LoadCredential=unifi-office-key:/etc/unifi-mcp/secrets/office-api-key
Environment=UNIFI_CONSOLE_OFFICE_API_KEY_FILE=%d/unifi-office-key
```

The name is the console's `host_id`.
