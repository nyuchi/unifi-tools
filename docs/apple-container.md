# Apple `container`

[Apple's `container`](https://github.com/apple/container) runs OCI images in lightweight VMs on Apple silicon. The image is the same one Docker uses. (Run and checked on `container` 1.7.1; see [container-verification.md](container-verification.md). Bind mounts must be **directories**, so the secrets are mounted as one folder.)

```sh
mkdir -p secrets && printf '%s' 'YOUR-API-KEY' > secrets/unifi_api_key && chmod 600 secrets/*
container run --rm ghcr.io/nyuchi/unifi-tools unifi-ops token new read me   # note the file line
printf '%s\n' '<the file line>' > secrets/mcp_tokens   # files: unifi_api_key and mcp_tokens

container run -d --name unifi-mcp \
  --read-only \
  --publish 127.0.0.1:4311:4311 \
  --mount type=bind,source="$PWD/secrets",target=/run/secrets,readonly \
  -e LISTEN_ADDR=0.0.0.0:4311 \
  -e UNIFI_API_KEY_FILE=/run/secrets/unifi_api_key \
  -e MCP_BEARER_TOKENS_FILE=/run/secrets/mcp_tokens \
  -e MCP_RESOURCE_URL=http://127.0.0.1:4311/mcp \
  ghcr.io/nyuchi/unifi-tools

curl -s http://127.0.0.1:4311/healthz
```

Ports are published on `127.0.0.1` only. The poller needs a volume for its history; create one with `container volume create unifi-history` and add `--volume unifi-history:/data` and `--entrypoint /usr/local/bin/unifi-poller` to a second `container run`. Stop with `container stop unifi-mcp`.
