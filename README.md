# OneSocks

**English** · [简体中文](README.zh-CN.md)

One SOCKS5 endpoint for all your proxy subscriptions. Choose an outbound node with the SOCKS5 username.

OneSocks is a single Go binary with an embedded Web UI, a sing-box protocol engine, and SQLite storage. No separate frontend or database service is required.

[Download](https://github.com/wangsendi/onesocks/releases/latest) · [Container image](https://github.com/wangsendi/onesocks/pkgs/container/onesocks) · [Docker setup](#docker-linux)

![OneSocks node list with latency, exit IP, filters and pagination](.github/assets/nodes.png)

*Real application UI with fictional demonstration data. The Web UI supports Simplified Chinese and English.*

## Features

- Manage multiple subscriptions with scheduled and manual refreshes, or import pasted node content as a manual subscription.
- Show subscription traffic usage, remaining quota, and expiry when supplied by the provider.
- Select a node by its stable ID or unique full name, using a single SOCKS5 port.
- Enable or disable individual nodes; disabled nodes stay listed but stop accepting new sessions.
- Forward TCP and SOCKS5 UDP, including QUIC / HTTP/3 when the client and upstream node support UDP.
- Probe HTTP latency, exit IP, location, and IP risk, with a shared concurrency limit and streamed batch results.
- Search, filter, sort, paginate, and export nodes as CSV, SOCKS5 links, or JSON.
- Keep subscriptions, nodes, and probe results across restarts in SQLite.
- Switch between light and dark themes, and between Simplified Chinese and English, in the Web UI.

Subscriptions are added by URL or by pasting node content into the Web UI or the import API. Supported documents: **Clash / Mihomo YAML**, **Surge profiles**, **sing-box JSON**, **V2Ray / Xray JSON**, **URI lists**, **provider proxy lists**, **WireGuard profiles**, and **Base64-encoded subscriptions**—the format is detected automatically, and one pasted document may mix share links with `host:port:user:pass` lines. A paste import becomes a **manual subscription**: it is named 手动导入 (Manual import) by default, is never fetched again, and its content is parsed only at import time. Supported node protocols include **Shadowsocks, VLESS, VMess, Trojan, Hysteria2, Hysteria (v1), TUIC, Snell, AnyTLS, HTTP, SOCKS5, and WireGuard**, with TLS, Reality, WebSocket, and gRPC where applicable. Share links cover `ss://`, `vmess://`, `vless://`, `trojan://`, `hysteria2://` (`hy2://`), `tuic://`, `anytls://`, `http(s)://`, `socks5://` / `socks5h://`, and `wireguard://`; Shadowsocks links accept the `udp-over-tcp` flag, and HTTP / SOCKS5 links accept base64-encoded `user:pass` userinfo.

A provider proxy list is plain text with one `host:port:user:pass` or `host:port` entry per line, imported as HTTP CONNECT proxies with default node names like `http-address:port`; bracketed IPv6 hosts and passwords containing colons are supported. Import SOCKS5 pools as `socks5://` or `socks5h://user:pass@host:port` links (mixable with share links and proxy lists in the same subscription); HTTP proxies also accept `http(s)://` links. These proxies carry TCP only, without UDP.

WireGuard nodes import as sing-box endpoints, which is how Cloudflare WARP is used: import a wgcf-generated `[Interface]` / `[Peer]` profile or a `wireguard://` share link, and the node is named `warp`. WARP reserved bytes come from the `[Interface]` extension key `Reserved = 1,2,3` or the comment line `# client_id: <base64>`; a profile without them imports with a warning because WARP servers usually reject handshakes lacking reserved bytes. The pre-1.12 sing-box wireguard outbound schema (`server` / `peer_public_key` / `local_address`) is converted to the endpoint schema automatically. Builds require the `with_gvisor` tag (release builds include it).

Instead of preparing a profile, use the "Register WARP" action in the Web UI: it enrolls identities through Cloudflare's public device-registration endpoint and merges them into a pool subscription automatically (up to 50 per call; registering again extends the pool and keeps node numbering stable). The dialog accepts a subscription name and defaults to "WARP"; when another subscription already owns that name, the pool becomes "WARP-2", "WARP-3", and so on. Registered subscriptions use the `warp://pool` address — refreshes never refetch them, the pool is managed solely by the register endpoint.

Clash imports cover the protocols above, TCP / WebSocket / gRPC transports, TLS / Reality, WebSocket early data and HTTP upgrade, and the `obfs` / `v2ray-plugin` Shadowsocks plugins. Unsupported protocols or options are skipped with warnings; if no valid nodes remain, the import fails and a refresh preserves the previous nodes. Proxy groups, rules, DNS settings, chained outbounds, and nested `proxy-providers` are not imported. For a configuration containing only provider references, add the provider’s subscription URL directly.

Surge imports read the `[Proxy]` section or a standalone policy list, including quoted values and comments. Supported protocols are Shadowsocks, VMess, VLESS, Trojan, Hysteria2, AnyTLS, Snell, TUIC, and SOCKS5. Other sections and `#!include` files are not imported. V2Ray / Xray imports accept full JSON configurations, individual outbounds, and configuration arrays for Shadowsocks, VMess, VLESS, and Trojan; URI subscriptions used by V2RayN and V2RayNG are also supported. Unsupported transports or protocol features are reported as warnings.

## Quick start

### Download a binary

Download the archive matching your OS and CPU from [Releases](https://github.com/wangsendi/onesocks/releases/latest). Linux and macOS use `.tar.gz`; Windows uses `.zip`. Both amd64 and arm64 builds are provided, with `checksums.txt` for SHA-256 verification.

Extract the archive, open its directory, and run:

```bash
./onesocks -config config.yaml
# Windows PowerShell: .\onesocks.exe -config config.yaml
```

Open **<http://127.0.0.1:8080>**, add a subscription, then open a node's **详情** (Details) drawer to copy its SOCKS5 link or curl command. The bundled config listens on `127.0.0.1:1080` for SOCKS5 and `127.0.0.1:8080` for the UI/API.

### Docker (Linux)

Images: `ghcr.io/wangsendi/onesocks:latest` or a pinned tag such as `:v0.2.0`, for **linux/amd64** and **linux/arm64**.

```bash
mkdir onesocks && cd onesocks
curl -fsSLO https://raw.githubusercontent.com/wangsendi/onesocks/main/compose.yaml
curl -fsSL https://raw.githubusercontent.com/wangsendi/onesocks/main/configs/config.docker.yaml -o config.yaml
# Edit config.yaml if needed, then start:
docker compose up -d
docker compose logs -f
```

Open **<http://127.0.0.1:8080>** on the Docker host. The default config only permits local access. For remote access, change the listener addresses to an appropriate host IP or `0.0.0.0`, set `socks_password` and `api_token`, and restrict access with your firewall. The UI/API exposes subscription URLs and node credentials.

The Compose file uses **host networking**. SOCKS5 UDP allocates a different temporary relay port for each session; publishing only `1080/tcp`, `1080/udp`, and `8080/tcp` on a bridge network does **not** expose those relay ports. Remote clients must be able to reach the returned host address and UDP port. These instructions target Docker Engine on Linux; Docker Desktop networking does not provide the same guarantees. Native binaries are the recommended starting point on macOS and Windows.

The named volume `onesocks-data` stores the database in `/var/lib/onesocks`. Keep this `data_dir` when using the supplied mounts. Restart after editing the config; `docker compose down` preserves the volume, while `down -v` deletes it.

Without Compose, after downloading `config.yaml` as above:

```bash
docker run -d --name onesocks --restart unless-stopped \
  --network host \
  --mount type=bind,src="$(pwd)/config.yaml",dst=/etc/onesocks/config.yaml,readonly \
  --mount type=volume,src=onesocks-data,dst=/var/lib/onesocks \
  ghcr.io/wangsendi/onesocks:latest
```

Upgrade with `docker compose pull && docker compose up -d`. Set `ONESOCKS_VERSION=v0.2.0` in a `.env` file next to `compose.yaml` to pin a version. The container runs as UID/GID `65532`; if you replace the named volume with a bind mount, make that directory writable by this user.

### Build from source

Use **Go 1.27 or later** (the release toolchain), and run from the repository root:

```bash
make build
./bin/onesocks
```

Without `-config`, program defaults are used: SOCKS5 on `127.0.0.1:1080`, UI/API on `127.0.0.1:8080`, and data in `./data`. To customize settings, create `config.yaml` using the example below and pass `-config config.yaml`.

```bash
# Build a local container image instead:
docker build --build-arg VERSION=dev -t onesocks:local .
```

## Connect through a node

The node table has per-node enable / disable switches, checkbox multi-select with a floating selection bar (enable, disable, probe the selection, clear it), sortable column headers, and resizable columns whose widths are remembered per browser. Clicking **详情** (Details) opens a maskless drawer beside the table with the SOCKS5 username, a one-line socks5 link and curl command to copy, inline probes, and prev / next navigation (arrow keys walk the currently filtered list).

![OneSocks connection drawer with SOCKS5 username and curl command](.github/assets/connection.png)

*All addresses, nodes, and credentials shown here are demonstration data.*

For API-based setup, add a subscription and list its nodes:

```bash
curl -X POST http://127.0.0.1:8080/api/subscriptions \
  -H 'Content-Type: application/json' \
  -d '{"name":"My subscription","url":"https://example.com/subscription","refresh_interval":"6h"}'

curl http://127.0.0.1:8080/api/nodes
```

Replace `NODE_USERNAME` with `items[].username` from that response:

```bash
curl --proxy socks5h://127.0.0.1:1080 \
  --proxy-user 'NODE_USERNAME:anything' \
  --max-time 30 https://ipinfo.io/json
```

SOCKS5 username/password authentication is required. If `socks_password` is empty, any **nonempty** password is accepted; otherwise use the configured password. No-auth SOCKS5 clients cannot select a node.

A node ID is `n_` followed by `MD5(subscription_id + "\x00" + original_node_name)`. Renaming the subscription or updating node settings preserves the ID; renaming the original node changes it. Duplicate original names within one subscription keep the last entry. A unique full display name, such as `My subscription-Tokyo 01`, also works as a username if it fits within 255 bytes.

## Configuration

```yaml
socks_listen: 127.0.0.1:1080
api_listen: 127.0.0.1:8080
data_dir: data
socks_password: ""
api_token: ""
probe_concurrency: 16
probe_latency_timeout: 5s
probe_ip_timeout: 15s
probe_speed_timeout: 20s
probe_speed_url: ""
probe_latency_url: ""
probe_ip_url: ""
outbound_interface: ""
node_ip_preference: auto
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `socks_listen` | `127.0.0.1:1080` | SOCKS5 listening address |
| `api_listen` | `127.0.0.1:8080` | Web UI and API listening address |
| `data_dir` | `data` | Directory containing `onesocks.db` |
| `socks_password` | empty | Shared SOCKS5 password; empty accepts any nonempty password |
| `api_token` | empty | API Bearer token; empty disables API authentication |
| `probe_concurrency` | `16` | Positive integer; shared limit across individual and batch probes |
| `probe_latency_timeout` | `5s` | Per-node time limit for one HTTP latency probe |
| `probe_ip_timeout` | `15s` | Per-node time limit for one IP check |
| `probe_latency_url` | Cloudflare `generate_204` | Target URL for latency probes; empty uses `https://cp.cloudflare.com/generate_204` |
| `probe_ip_url` | iplogs check endpoint | Target URL for IP checks; empty uses `https://iplogs.com/v1/check` |
| `probe_speed_timeout` | `20s` | Speed test budget (10s download window + connect headroom) |
| `probe_speed_url` | Cloudflare __down endpoint | Download target for speed tests; empty uses `https://speed.cloudflare.com/__down?bytes=50000000` |
| `outbound_interface` | empty | Bind outbound connections to an interface; empty uses system routing |
| `node_ip_preference` | `auto` | Proxy server address preference: `auto`, `ipv4`, or `ipv6` |

Relative paths are resolved from the working directory. Config changes require a restart. With `api_token` set, sign in to the Web UI with the token and add this header to API calls:

```bash
curl -H 'Authorization: Bearer YOUR_TOKEN' http://127.0.0.1:8080/api/nodes
```

The UI and API return full subscription URLs, outbound configurations, and service settings, including credentials. Use authenticated, restricted access when exposing the service beyond localhost.

`outbound_interface` applies to node connections, node DNS lookups, and subscription downloads. When running beside a TUN client, choose your physical interface, such as `eth0`, if needed. Interface binding depends on OS permissions and routing; a DNS server returning Fake-IP addresses may also require DNS exclusions or changes.

Set `node_ip_preference: ipv4` or `ipv6` to prefer that address family when connecting to a proxy server by hostname. The other family remains available as a fallback; literal IP server addresses are unchanged. `auto` preserves the existing resolver behavior and any preference in the imported node. Restart after changing this setting. It affects the connection to the proxy server, not subscription downloads or the proxy's choice of exit IP when reaching a destination website.

## Probes and exports

**HTTP latency** sends HEAD requests through the selected node to the latency probe URL (Cloudflare `generate_204` by default), preferring the second request over a reused connection. **IP checks** query the configured IP service ([iplogs](https://iplogs.com/) by default) through the node for exit IP, location, network details, and risk evidence. Risk scores range from 0 to 1; higher values indicate stronger evidence of proxy use. Both targets and their per-node time limits (5 seconds for latency, 15 seconds for IP checks) are configurable through the settings above.

These are diagnostic checks, **not upload/download speed tests**. They use TCP and do not establish UDP availability.

Batch probes and exports apply to **all filtered nodes**, including other pages. The shared concurrency limit defaults to 16; excess work waits in a cancellable queue. Results arrive as each node finishes, and a failed node does not stop the rest. Closing the batch request cancels its running and queued work. Results are saved to SQLite keyed by node identity and persist across subscription updates: changing a node's outbound configuration does not clear its previous results, so numbers may reflect the configuration in effect when the probe ran. Removing a node from its subscription deletes its stored results.

A batch check skips nodes that already have a successful saved result of the same kind within the current filters, so adding a subscription does not require re-checking every node; selected nodes are always probed again.

## HTTP API

Requests and responses use JSON; list responses contain `items`. Batch probes return NDJSON.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/subscriptions` | List subscriptions and refresh status |
| POST | `/api/subscriptions` | Add and immediately fetch a subscription |
| POST | `/api/subscriptions/import` | Store pasted content as a manual subscription |
| PATCH | `/api/subscriptions/{id}` | Update name, URL, or refresh interval |
| POST | `/api/subscriptions/{id}/refresh` | Refresh a subscription |
| DELETE | `/api/subscriptions/{id}` | Delete a subscription and its nodes |
| POST | `/api/subscriptions/refresh` | Refresh subscriptions in bulk |
| POST | `/api/subscriptions/delete` | Delete subscriptions in bulk |
| GET | `/api/nodes` | List nodes; optional `subscription_id` filter |
| POST | `/api/nodes/enabled` | Enable or disable nodes in bulk |
| POST | `/api/nodes/{id}/latency` | Probe HTTP latency |
| POST | `/api/nodes/{id}/ip-check` | Probe exit IP and risk |
| POST | `/api/nodes/probe` | Stream batch probe results |
| POST | `/api/warp/register` | Register WARP identities into the pool subscription |
| GET | `/api/status` | Version, readiness, uptime, and counts |
| GET | `/api/config` | Current service configuration |

```bash
curl -N -X POST http://127.0.0.1:8080/api/nodes/probe \
  -H 'Content-Type: application/json' \
  -d '{"ids":["NODE_ID"],"kind":"latency"}'
```

`kind` is `latency` or `ip-check`. Each line contains `id` and either `node` or `error`; probe failures can also appear in `node.latency.error` or `node.ip_check.error`. Latency probes have a 5-second limit and IP probes 15 seconds by default (`probe_latency_timeout`, `probe_ip_timeout`), and each stream write 30 seconds. Batch streams are exempt from the normal 3-minute API deadline.

Batch endpoints ignore unknown or blank IDs instead of failing and take a `{"ids":[…]}` body. Every node item carries `enabled`. `POST /api/nodes/enabled` also requires `"enabled": true|false` and returns `{"updated":N}`; it stores a per-node flag that survives subscription refreshes: disabled nodes stay listed with `"enabled": false`, but stop resolving new SOCKS sessions while sessions that already hold a lease keep running; re-enabling rebuilds the runtime.

`POST /api/subscriptions/import` takes `{"name":"…","content":"…"}` and answers `201` with the same shape as subscription creation (`subscription`, `generation`, `warnings`); content that parses to zero nodes returns `400` with the parser diagnostics and creates nothing. `POST /api/subscriptions/refresh` refreshes each subscription sequentially and returns `{"subscriptions":[…],"errors":[…],"warnings":[…]}`: each item matches the subscription list, failures are collected as `"id: message"` entries in `errors`, and `errors` / `warnings` are omitted when empty (manual imports report their no-op in `warnings`). `POST /api/subscriptions/delete` returns `{"deleted":N}`. `POST /api/warp/register` takes `{"count":1–50,"name":"WARP"}` and returns the same shape as subscription creation.

Subscriptions refresh every 6 hours unless configured otherwise; manual imports have no fetch source and never schedule a refresh. URL fragments are removed before storage and fetching. Failed refreshes preserve the last successful nodes. Restarting restores saved nodes and probe results without forcing a subscription refresh. Scheduled refreshes continue from each subscription's saved last attempt time; overdue subscriptions refresh on the next scheduler tick. Manual refresh remains available.

Subscription requests identify as `OneSocks/<version>`. If a provider returns HTTP 403, OneSocks retries once with `User-Agent: sing-box`, within the same fetch timeout, for providers that require a recognized proxy client.

The subscription list reads the provider's `Subscription-Userinfo` response header on a successful subscription fetch. Remaining traffic is `total - upload - download`, clamped to zero. The UI uses binary units (1 GiB = 1024³ bytes); these are the provider's account statistics as of the last successful refresh, not live OneSocks transfer counters. Missing or invalid fields are shown as unavailable; a missing or zero total does not imply unlimited traffic. Refresh failures retain the previous statistics.

`GET /api/subscriptions` includes an optional `traffic` object on each item:

```json
{
  "upload_bytes": 1073741824,
  "download_bytes": 41875931136,
  "total_bytes": 214748364800,
  "expires_at": "2027-01-01T00:00:00Z"
}
```

Traffic statistics are saved in SQLite and restored after restart. Existing databases upgrade automatically without losing nodes or probe results. Existing subscriptions obtain statistics on their next successful scheduled or manual refresh.

## TCP, UDP, and QUIC

TCP CONNECT and UDP ASSOCIATE run in the **same process**; SOCKS5 BIND is not supported. For UDP, the client authenticates over TCP, keeps that control connection open, and sends SOCKS5-encapsulated datagrams to the returned UDP relay address. UDP payloads do not travel over that TCP control connection. The transport to the upstream proxy depends on its protocol; for example, AnyTLS encapsulates UDP over its own stream transport.

QUIC / HTTP/3 requires UDP support in **both the client and the selected node**. A TCP-only SOCKS5 client does not gain UDP support automatically. Each association uses an ephemeral UDP port, which must be reachable by the client, including through any container networking, NAT, or firewall.

UDP associations and destination connections expire after 2 minutes of inactivity. Each association allows up to 128 destinations, with 8 queued packets per destination. Packets beyond these limits and SOCKS5 fragments are dropped.


## Development and releases

```bash
make test
make race
go vet -tags with_utls,with_gvisor ./...
make fuzz
make lint
make build VERSION=v0.2.0
bash scripts/package.sh v0.2.0 linux amd64
```

Builds use `with_utls,with_gvisor` for uTLS, Reality and the WireGuard netstack. `make fuzz` smoke-runs the parser fuzz targets for 45 and 30 seconds; `make lint` runs [golangci-lint](https://golangci-lint.run) (install it separately; config lives in `.golangci.yml`). The web UI is a React 19 + TypeScript app built with Vite and Ant Design, with state managed by zustand, light and dark themes, and a persisted Simplified Chinese / English switch (dictionaries in `frontend/src/i18n/`, store slices in `frontend/src/store/`). It lives in `frontend/`, is built to `internal/webui/dist/` and embedded with `go:embed`; `make ui` (run automatically by `make build`/`make test`/`make run`) rebuilds it, and `go build` fails if the build output is missing.

Pushes to `main` and pull requests run a [test workflow](https://github.com/wangsendi/onesocks/blob/main/.github/workflows/test.yml) that executes the tag-gated `with_utls` / `with_gvisor` tests plus an untagged full run. Dependabot keeps Go modules, frontend npm dependencies, and GitHub Actions up to date with weekly update PRs.

### Web UI development

```bash
npm ci --prefix frontend
npm run dev --prefix frontend     # Vite dev server, proxies /api to 127.0.0.1:10802
npm run build --prefix frontend   # writes internal/webui/dist/, then `go run` serves it
```

Pushing a `v*` version tag runs the [release workflow](https://github.com/wangsendi/onesocks/blob/main/.github/workflows/release.yml): tests, six platform archives, SHA-256 checksums, multi-architecture GHCR images, and a GitHub Release. Publishing uses the repository's automatic `GITHUB_TOKEN` with `contents: write` and `packages: write`; no separate registry secret is needed. For a newly created GHCR package, the repository owner may need to set its visibility to **Public** in package settings to allow anonymous pulls.

## License

See [LICENSE](LICENSE). The proxy engine is [sing-box](https://github.com/SagerNet/sing-box); dependency licenses also apply when distributing builds.
