# Deploying to a Proxmox LXC behind Cloudflare Access

This is the path used for the maintainers' own home network. It runs the three services as systemd units
in one unprivileged LXC, published through a Cloudflare Tunnel with Cloudflare Access in front. Replace
every `<placeholder>`. Nothing here is specific to Proxmox: any Linux host works the same way.

## 0. A UniFi API key

Create a **cloud Site Manager key** at `unifi.ui.com` → Settings → API Keys, as the console owner. It
reads sites, hosts and devices. Reading the console's own settings (firewall policies, networks, the
security log) needs a key the console accepts for those calls; if a call answers `403`, use a key with
console access.

Put the key in a file, never in the repository, a shell history or a chat.

## 0b. Or talk to one console directly

If the container can reach your console's address, a key made on the console itself (Network →
Settings → Integrations) works without the cloud. Set:

- `UNIFI_BASE_URL=https://<console address>`
- `UNIFI_LOCAL=true`
- `UNIFI_CERT_SHA256=<fingerprint>`: the SHA-256 of the console's certificate. A console's own
  certificate names no public host, so it is trusted by this pin and by nothing else (a different
  certificate is refused, and the handshake signature is still checked). Read it with
  `openssl s_client -connect <address>:443 </dev/null | openssl x509 -noout -fingerprint -sha256`.
  A renewed console certificate needs the new fingerprint.

In this mode there is one console, called `local`. Open the firewall for that container alone, on
port 443 alone, and log it.

## 1. Get the binaries

Download from the GitHub release, then verify the checksums:

```sh
gh release download vX.Y.Z -R <owner>/unifi-tools -p '*x86_64-unknown-linux-musl*'
sha256sum -c SHA256SUMS-x86_64-unknown-linux-musl
sudo install -m 0755 unifi-mcp-x86_64-unknown-linux-musl /usr/local/bin/unifi-mcp   # likewise unifi-poller, unifi-dashboard, unifi-ops
```

The binaries are static musl builds; the host needs no runtime. Building from source is
`cargo build --release --locked --target x86_64-unknown-linux-musl` (see `CONTRIBUTING.md`).

## 2. Install the services

Follow [deploy-systemd.md](deploy-systemd.md): two users (`unifi`, `unifi-mcp`), the units in
`deploy/systemd/`, and the key as a root-only credential file that systemd hands to each service
(`LoadCredential`). Check each service before enabling it:

```sh
unifi-mcp --check --probe      # reads the config and makes one read-only call to UniFi
```

## 3. Cloudflare Access

Two settings do the work; both are made in the Zero Trust dashboard (this repository never touches
Cloudflare):

1. A self-hosted Access application for the dashboard hostname, with an Allow policy for you only. Set
   `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` in the dashboard's environment, so it checks the token again.
2. For the MCP server, a **separate** Access application for the paths `/mcp` (Managed OAuth on, the same
   Allow policy, dynamic client registration allowing the callback URLs of your MCP clients) and
   `/.well-known` (a Bypass policy so the OAuth discovery documents are public). Set `ACCESS_AUD` of
   `unifi-mcp` to the audience tag of the `/mcp` application. Set the grant under `oauth_configuration`
   to a short access token and a two-week session, as Cloudflare advises for agents:
   `"grant": {"access_token_lifetime": "15m", "session_duration": "336h"}`. Access checks its policy again
   at every refresh. With `24h` the connector signs itself out a day after every sign-in.

Check from outside the network: `POST /mcp` without a token answers `401`, and
`/.well-known/cloudflare-access-protected-resource/mcp` returns a JSON document naming your team domain.

## 4. Publishing

Run `cloudflared` on a host that can reach the LXC, with a hostname per service (or one hostname and a
reverse proxy that routes `/mcp` and `/.well-known` to port 4311 and everything else to 4310). No port is
opened on the router.

If your local DNS resolves the hostname to a private address (split-horizon DNS), browsers on the LAN skip
Cloudflare and never get an Access token. Remove that record, or the login callback fails.

## 5. Add it to Claude

Settings → Connectors → Add custom connector, URL `https://<hostname>/mcp`. Start with `unifi_execute`, operation `status`.

## 6. Rollback

Reinstall the previous binary and `systemctl restart`. Writes off at once: `UNIFI_WRITES_ENABLED=false`.
