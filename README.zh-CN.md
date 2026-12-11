# OneSocks

[English](README.md) · **简体中文**

将多个代理订阅聚合到一个 SOCKS5 端口，通过用户名选择出站节点。

OneSocks 使用 Go 编写，内嵌 Web 管理界面和 sing-box 协议引擎，使用 SQLite 存储数据，无需单独部署前端或数据库服务。

[下载安装包](https://github.com/wangsendi/onesocks/releases/latest) · [容器镜像](https://github.com/wangsendi/onesocks/pkgs/container/onesocks) · [Docker 部署](#dockerlinux)

![OneSocks 节点列表：延迟、出口 IP、筛选和分页](.github/assets/nodes.png)

*截图来自实际管理界面，节点和检测结果均为虚构的演示数据。管理界面支持简体中文和英文。*

## 功能

- 管理多个订阅，支持定时刷新和手动刷新，也可把粘贴的节点内容导入为手动订阅。
- 服务商提供信息时，显示订阅已用流量、剩余额度和到期时间。
- 使用稳定的节点 ID 或唯一完整名称作为用户名，通过同一个 SOCKS5 端口选择节点。
- 支持单个节点启用 / 禁用；禁用的节点仍会列出，但不再接受新会话。
- 转发 TCP 和 SOCKS5 UDP；客户端和节点支持 UDP 时，可承载 QUIC / HTTP/3。
- 检测 HTTP 延迟、出口 IP、位置和 IP 风险，支持共享并发上限及流式批量检测。
- 搜索、组合筛选、排序、分页，导出 CSV、SOCKS5 链接或 JSON。
- 使用 SQLite 保存订阅、节点及检测结果，重启后恢复。
- 管理界面支持浅色 / 深色主题，以及简体中文 / 英文切换。

订阅可以通过 URL 添加，也可以把节点内容直接粘贴到管理界面或导入 API。支持的格式包括 **Clash / Mihomo YAML、Surge 配置、sing-box JSON、V2Ray / Xray JSON、URI 列表、服务商代理列表、WireGuard 配置和 Base64 编码的订阅**，格式自动识别，同一份粘贴内容可以混写分享链接和 `host:port:user:pass` 行。粘贴导入会生成**手动订阅**：默认命名为「手动导入」，之后不再重新拉取，内容只在导入时解析。支持的节点协议包括 **Shadowsocks、VLESS、VMess、Trojan、Hysteria2、Hysteria（v1）、TUIC、Snell、AnyTLS、HTTP、SOCKS5 和 WireGuard**，以及相应协议的 TLS、Reality、WebSocket 和 gRPC 配置。分享链接支持 `ss://`、`vmess://`、`vless://`、`trojan://`、`hysteria2://`（`hy2://`）、`tuic://`、`anytls://`、`http(s)://`、`socks5://` / `socks5h://` 和 `wireguard://`；Shadowsocks 链接支持 `udp-over-tcp` 参数，HTTP / SOCKS5 链接支持 base64 编码的 `user:pass` 凭据。

服务商代理列表是每行一条的 `host:port:user:pass` 或 `host:port` 文本，按 HTTP CONNECT 代理导入，节点名默认为 `http-地址:端口`；支持方括号 IPv6 与含冒号的密码。SOCKS5 代理池请使用 `socks5://` 或 `socks5h://user:pass@host:port` 链接（可与分享链接、代理列表混在同一订阅中），HTTP 代理也可用 `http(s)://` 链接导入。这类代理仅支持 TCP，不支持 UDP。

WireGuard 节点按 sing-box endpoint 导入，用于 Cloudflare WARP：直接把 wgcf 生成的 `[Interface]` / `[Peer]` 配置文件或 `wireguard://` 分享链接作为订阅导入，节点名为 `warp`。WARP 的 reserved 字节通过 `[Interface]` 段的扩展键 `Reserved = 1,2,3` 或注释行 `# client_id: <base64>` 提供，缺失时导入成功但给出警告（WARP 服务端通常会拒绝无 reserved 的握手）。旧版 sing-box wireguard outbound 格式（`server` / `peer_public_key` / `local_address`）会自动转换为 endpoint 格式。构建需要 `with_gvisor` 标签（发布构建已包含）。

也可以不准备配置文件，直接在管理界面点击「注册 WARP」，通过 Cloudflare 公开设备注册接口批量创建身份并自动并入一个池订阅（每次最多 50 个；再次注册会扩展现有池并保持节点编号稳定）。弹窗支持自定义订阅名称，默认为「WARP」；若该名称已被其他订阅占用，池订阅会依次命名为「WARP-2」「WARP-3」等。注册产生的订阅使用 `warp://pool` 地址，刷新不会重新拉取，池子只由注册端点管理。

Clash 导入覆盖上述协议，支持 TCP / WebSocket / gRPC、TLS / Reality、WebSocket early data 和 HTTP upgrade，以及 Shadowsocks 的 `obfs` / `v2ray-plugin` 插件。不支持的协议或选项会跳过并返回提示；没有有效节点时导入失败，刷新失败会保留之前的节点。不导入策略组、规则、DNS 设置、链式出站，也不递归拉取 `proxy-providers`。若配置只有 provider 引用，请直接添加 provider 的订阅 URL。

Surge 导入 `[Proxy]` 段或独立节点列表，支持带引号的参数和注释，覆盖 Shadowsocks、VMess、VLESS、Trojan、Hysteria2、AnyTLS、Snell、TUIC 和 SOCKS5；其他配置段及 `#!include` 文件不导入。V2Ray / Xray 支持完整 JSON 配置、单个出站及多配置数组中的 Shadowsocks、VMess、VLESS、Trojan 节点，也兼容 V2RayN、V2RayNG 使用的 URI 订阅。不支持的传输或协议选项会返回提示。

## 快速开始

### 下载安装包

从 [Releases](https://github.com/wangsendi/onesocks/releases/latest) 下载对应系统与 CPU 架构的安装包。Linux 和 macOS 使用 `.tar.gz`，Windows 使用 `.zip`，均提供 amd64 和 arm64 构建，并附带 `checksums.txt` 用于 SHA-256 校验。

解压并进入目录后运行：

```bash
./onesocks -config config.yaml
# Windows PowerShell：.\onesocks.exe -config config.yaml
```

打开 **<http://127.0.0.1:8080>**，添加订阅，打开节点的「详情」抽屉即可复制 SOCKS5 链接或 curl 命令。安装包中的配置默认使用 `127.0.0.1:1080` 提供 SOCKS5，使用 `127.0.0.1:8080` 提供管理界面和 API。

### Docker（Linux）

镜像为 `ghcr.io/wangsendi/onesocks:latest`，也可固定版本，例如 `:v0.2.0`。支持 **linux/amd64** 和 **linux/arm64**。

```bash
mkdir onesocks && cd onesocks
curl -fsSLO https://raw.githubusercontent.com/wangsendi/onesocks/main/compose.yaml
curl -fsSL https://raw.githubusercontent.com/wangsendi/onesocks/main/configs/config.docker.yaml -o config.yaml
# 按需编辑 config.yaml，然后启动：
docker compose up -d
docker compose logs -f
```

在 Docker 宿主机打开 **<http://127.0.0.1:8080>**。默认只允许本机访问。如需远程访问，将监听地址改成适当的宿主机 IP 或 `0.0.0.0`，设置 `socks_password` 和 `api_token`，并通过防火墙限制访问范围。管理界面和 API 会返回完整订阅地址和节点凭据。

Compose 使用 **host 网络模式**。SOCKS5 UDP 为每个会话分配临时中继端口；在 bridge 网络下只映射 `1080/tcp`、`1080/udp` 和 `8080/tcp`，**无法**开放这些临时端口。远程客户端必须能访问协商返回的宿主机地址和 UDP 端口。此部署方式面向 Linux Docker Engine，Docker Desktop 的网络行为并不相同；macOS 和 Windows 建议先使用原生安装包。

命名卷 `onesocks-data` 将数据库持久化到 `/var/lib/onesocks`。使用附带的挂载配置时，请保留这一 `data_dir`。修改配置后需重启；`docker compose down` 保留数据卷，`down -v` 会删除数据卷。

不使用 Compose 时，先按上面的方式下载 `config.yaml`，再运行：

```bash
docker run -d --name onesocks --restart unless-stopped \
  --network host \
  --mount type=bind,src="$(pwd)/config.yaml",dst=/etc/onesocks/config.yaml,readonly \
  --mount type=volume,src=onesocks-data,dst=/var/lib/onesocks \
  ghcr.io/wangsendi/onesocks:latest
```

使用 `docker compose pull && docker compose up -d` 升级。在 `compose.yaml` 同目录的 `.env` 文件中设置 `ONESOCKS_VERSION=v0.2.0` 可固定版本。容器以 UID/GID `65532` 运行；改用宿主机目录挂载数据时，需保证该用户对目录有写权限。

### 从源码构建

使用 **Go 1.27 或更新版本**（发布使用的工具链），在仓库根目录执行：

```bash
make build
./bin/onesocks
```

不传 `-config` 时使用程序默认值：SOCKS5 为 `127.0.0.1:1080`，管理界面和 API 为 `127.0.0.1:8080`，数据保存在 `./data`。需要自定义时，按下方配置示例创建 `config.yaml`，并通过 `-config config.yaml` 启动。

```bash
# 也可以自行构建容器镜像：
docker build --build-arg VERSION=dev -t onesocks:local .
```

## 使用节点

节点列表支持单个节点的启用 / 禁用开关、复选框多选与浮动选择栏（启用、禁用、检测所选、取消选择）、可点击排序的表头，以及可拖拽调整的列宽（按浏览器记忆）。点击「详情」会在表格旁打开一个无遮罩的抽屉，展示 SOCKS5 用户名、可复制的单行 socks5 链接和 curl 命令，可在抽屉内直接检测，也支持上一个 / 下一个节点（方向键在当前筛选结果中切换）。

![OneSocks 连接面板：SOCKS5 用户名和 curl 命令](.github/assets/connection.png)

*截图中的地址、节点与密码均为演示数据。*

也可以通过 API 添加订阅并获取节点列表：

```bash
curl -X POST http://127.0.0.1:8080/api/subscriptions \
  -H 'Content-Type: application/json' \
  -d '{"name":"我的订阅","url":"https://example.com/subscription","refresh_interval":"6h"}'

curl http://127.0.0.1:8080/api/nodes
```

将 `NODE_USERNAME` 替换为响应中 `items[].username` 的值：

```bash
curl --proxy socks5h://127.0.0.1:1080 \
  --proxy-user 'NODE_USERNAME:anything' \
  --max-time 30 https://ipinfo.io/json
```

SOCKS5 必须使用用户名/密码认证。`socks_password` 留空时接受任意**非空**密码，设置后则需使用配置中的密码。仅支持无认证模式的 SOCKS5 客户端无法选择节点。

节点 ID 为 `n_` 加 `MD5(subscription_id + "\x00" + 原节点名)`。订阅改名或节点配置更新不会改变 ID，原节点改名会生成新 ID。同一订阅中名称重复的节点保留最后一条。唯一的完整展示名称（例如 `我的订阅-Tokyo 01`）也可作为用户名，但不能超过 255 字节。

## 配置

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

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `socks_listen` | `127.0.0.1:1080` | SOCKS5 监听地址 |
| `api_listen` | `127.0.0.1:8080` | 管理界面和 API 监听地址 |
| `data_dir` | `data` | `onesocks.db` 所在目录 |
| `socks_password` | 空 | 共用 SOCKS5 密码；留空接受任意非空密码 |
| `api_token` | 空 | API Bearer 令牌；留空关闭 API 鉴权 |
| `probe_concurrency` | `16` | 正整数；单节点和所有批量检测共享的并发上限 |
| `probe_latency_timeout` | `5s` | 单次 HTTP 延迟检测的节点侧限时 |
| `probe_ip_timeout` | `15s` | 单次 IP 检测的节点侧限时 |
| `probe_latency_url` | Cloudflare `generate_204` | 延迟检测目标 URL；留空使用 `https://cp.cloudflare.com/generate_204` |
| `probe_ip_url` | iplogs 检测端点 | IP 检测目标 URL；留空使用 `https://iplogs.com/v1/check` |
| `probe_speed_timeout` | `20s` | 测速总预算（10 秒下载窗口 + 连接余量） |
| `probe_speed_url` | Cloudflare __down 端点 | 测速下载目标；留空使用 `https://speed.cloudflare.com/__down?bytes=50000000` |
| `outbound_interface` | 空 | 出站网卡；留空使用系统路由 |
| `node_ip_preference` | `auto` | 代理节点入口地址优先级：`auto`、`ipv4` 或 `ipv6` |

相对路径以工作目录为基准，修改配置后需重启。设置 `api_token` 后，管理界面需要输入令牌，API 请求需要携带认证头：

```bash
curl -H 'Authorization: Bearer YOUR_TOKEN' http://127.0.0.1:8080/api/nodes
```

管理界面和 API 返回完整订阅 URL、节点出站配置及服务配置，包括凭据。对本机以外提供服务时，请启用鉴权并限制访问范围。

`outbound_interface` 用于节点连接、节点 DNS 解析和订阅下载。与 TUN 客户端共存时，可按需指定实际物理网卡，例如 `eth0`。接口绑定取决于系统权限和路由；若 DNS 返回 Fake-IP 地址，还需调整 DNS 或添加排除规则。

设置 `node_ip_preference: ipv4` 或 `ipv6`，通过域名连接代理服务器时优先使用对应地址族，并保留另一地址族作为回退。节点直接填写 IP 地址时不改变地址；`auto` 保留原有解析行为和节点自带偏好。修改后需要重启。此选项控制本机到代理节点的入口连接，不影响订阅下载，也不决定代理访问目标网站时使用的出口 IP。

## 检测和导出

**HTTP 延迟**通过所选节点向延迟检测 URL（默认为 Cloudflare `generate_204`）发送 HEAD 请求，优先记录复用连接后的第二次响应耗时。**IP 检测**通过节点请求配置的 IP 服务（默认为 [iplogs](https://iplogs.com/)），获取出口 IP、位置、网络信息及风险证据。评分范围为 0–1，数值越高表示代理使用证据越强。检测目标与节点侧限时（延迟 5 秒、IP 检测 15 秒）都可通过上方配置项调整。

这些是诊断功能，**不是上传/下载测速**。检测使用 TCP，也不能据此判断 UDP 是否可用。

批量检测和导出作用于**筛选后的全部节点**，包含其他分页的结果。共享并发上限默认为 16，超出部分进入可取消的队列。结果按完成顺序返回，单个节点失败不影响其余节点。关闭批量请求会取消运行中及排队中的任务。检测结果保存到 SQLite，按节点 ID 长期保留：订阅更新改变节点出站配置时不会清除旧结果，数值可能反映检测时的旧配置；节点从订阅中移除时其结果随之删除。

批量检测会跳过当前筛选范围内已有同类成功结果的节点，新增订阅后无需重新检测全部节点；勾选的节点则会重新检测。

## HTTP API

请求和响应使用 JSON，列表通过 `items` 字段返回，批量检测使用 NDJSON。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/subscriptions` | 获取订阅列表及刷新状态 |
| POST | `/api/subscriptions` | 添加并立即拉取订阅 |
| POST | `/api/subscriptions/import` | 把粘贴内容保存为手动订阅 |
| PATCH | `/api/subscriptions/{id}` | 修改名称、URL 或刷新间隔 |
| POST | `/api/subscriptions/{id}/refresh` | 刷新订阅 |
| DELETE | `/api/subscriptions/{id}` | 删除订阅及其节点 |
| POST | `/api/subscriptions/refresh` | 批量刷新订阅 |
| POST | `/api/subscriptions/delete` | 批量删除订阅 |
| GET | `/api/nodes` | 获取节点，可通过 `subscription_id` 筛选 |
| POST | `/api/nodes/enabled` | 批量启用或禁用节点 |
| POST | `/api/nodes/{id}/latency` | 检测 HTTP 延迟 |
| POST | `/api/nodes/{id}/ip-check` | 检测出口 IP 和风险 |
| POST | `/api/nodes/probe` | 流式批量检测 |
| POST | `/api/warp/register` | 注册 WARP 身份并并入池订阅 |
| GET | `/api/status` | 获取版本、就绪状态、运行时长和数量 |
| GET | `/api/config` | 获取当前服务配置 |

```bash
curl -N -X POST http://127.0.0.1:8080/api/nodes/probe \
  -H 'Content-Type: application/json' \
  -d '{"ids":["NODE_ID"],"kind":"latency"}'
```

`kind` 可选 `latency` 或 `ip-check`。每行包含 `id` 及 `node` 或 `error`；检测失败原因也可能保存在 `node.latency.error` 或 `node.ip_check.error` 中。延迟检测默认限时 5 秒，IP 检测 15 秒（对应 `probe_latency_timeout`、`probe_ip_timeout`），每次流式写入最多等待 30 秒。批量流不受普通 API 的 3 分钟总时限限制。

批量接口的请求体为 `{"ids":[…]}`，会忽略未知或空白的 ID 而不是报错。每个节点条目都带有 `enabled` 字段。`POST /api/nodes/enabled` 还必须携带 `"enabled": true|false`，返回 `{"updated":N}`；它写入随订阅刷新保留的节点开关：禁用的节点仍会出现在列表中（`"enabled": false`），但不再解析新的 SOCKS 会话，已建立的会话不受影响；重新启用会重建运行时。

`POST /api/subscriptions/import` 接收 `{"name":"…","content":"…"}`，成功返回 `201`，结构与添加订阅一致（`subscription`、`generation`、`warnings`）；内容解析不出任何节点时返回 `400` 及解析诊断，且不会创建订阅。`POST /api/subscriptions/refresh` 逐个刷新订阅，返回 `{"subscriptions":[…],"errors":[…],"warnings":[…]}`：条目结构与订阅列表一致，失败项以 `"id: message"` 形式汇总在 `errors` 中，`errors` / `warnings` 为空时省略（手动订阅的刷新说明会出现在 `warnings` 里）。`POST /api/subscriptions/delete` 返回 `{"deleted":N}`。`POST /api/warp/register` 接收 `{"count":1–50,"name":"WARP"}`，返回结构与添加订阅一致。

订阅默认每 6 小时刷新；手动订阅没有拉取来源，不会进入定时刷新。URL 的片段标签在保存和请求前移除。刷新失败时保留上次成功的节点。重启时恢复已保存的节点和检测结果，不强制刷新订阅。定时刷新仍以各订阅保存的上次尝试时间计算；已到期的订阅会在下一次定时检查时刷新，也可手动刷新。

订阅请求默认使用 `OneSocks/<version>`。如果服务商返回 HTTP 403，会在同一次抓取超时内使用 `User-Agent: sing-box` 重试一次，兼容仅接受已知代理客户端的订阅服务。

每次成功拉取订阅时，从服务商返回的 `Subscription-Userinfo` 响应头读取流量和到期时间。剩余流量按 `总额 - 上传 - 下载` 计算，最低显示为 0；界面使用二进制单位（1 GiB = 1024³ 字节）。这些数据是服务商在上次成功刷新时提供的账户统计，不是 OneSocks 实时转发计数。缺失或无效字段显示为未提供，总额缺失或为 0 时不会推断为无限流量。刷新失败保留上次统计。

`GET /api/subscriptions` 的列表项可包含 `traffic` 对象：

```json
{
  "upload_bytes": 1073741824,
  "download_bytes": 41875931136,
  "total_bytes": 214748364800,
  "expires_at": "2027-01-01T00:00:00Z"
}
```

流量统计保存到 SQLite，重启后恢复。现有数据库自动升级，保留节点和检测结果；已有订阅在下次定时或手动刷新成功后获取统计。

## TCP、UDP 与 QUIC

TCP CONNECT 和 UDP ASSOCIATE 由**同一个进程**处理，不支持 SOCKS5 BIND。UDP 客户端先通过 TCP 认证，并保持这条控制连接，再向返回的 UDP 中继地址发送带 SOCKS5 头的数据包。UDP 数据不经过这条 TCP 控制连接。到上游代理的传输方式取决于节点协议，例如 AnyTLS 使用自己的流式传输封装 UDP。

QUIC / HTTP/3 要求**客户端和所选节点都支持 UDP**。仅支持 TCP 的 SOCKS5 客户端不会自动获得 UDP 能力。每个会话使用临时 UDP 端口，客户端必须能够访问该端口；部署容器、NAT 或防火墙时也需要满足这一条件。

UDP 会话及目标连接空闲 2 分钟后回收。每个会话最多保留 128 个目标，每个目标最多排队 8 个数据包。超出限制的包和 SOCKS5 分片包会被丢弃。


## 开发和发布

```bash
make test
make race
go vet -tags with_utls,with_gvisor ./...
make fuzz
make lint
make build VERSION=v0.2.0
bash scripts/package.sh v0.2.0 linux amd64
```

构建使用 `with_utls,with_gvisor` 支持 uTLS、Reality 和 WireGuard 网络栈。`make fuzz` 会对解析器的两个 fuzz 目标做 45 秒和 30 秒的冒烟测试；`make lint` 运行 [golangci-lint](https://golangci-lint.run)（需单独安装，配置在 `.golangci.yml`）。管理界面是 `frontend/` 下的 React 19 + TypeScript 应用，使用 Vite 和 Ant Design 构建，状态由 zustand 管理，提供浅色 / 深色主题和持久化的简体中文 / 英文切换（词典在 `frontend/src/i18n/`，store 分片在 `frontend/src/store/`）。构建产物输出到 `internal/webui/dist/` 并通过 `go:embed` 内嵌；`make ui`（`make build` / `make test` / `make run` 会自动执行）负责重新构建，缺少构建产物时 `go build` 会直接报错。

推送到 `main` 和提交 PR 会触发[测试工作流](https://github.com/wangsendi/onesocks/blob/main/.github/workflows/test.yml)，运行带 `with_utls` / `with_gvisor` 标签的测试以及一次不带标签的全量测试。Dependabot 每周为 Go 模块、前端 npm 依赖和 GitHub Actions 提交更新 PR。

### 前端开发

```bash
npm ci --prefix frontend
npm run dev --prefix frontend     # Vite 开发服务器，/api 代理到 127.0.0.1:10802
npm run build --prefix frontend   # 输出 internal/webui/dist/，之后 `go run` 即可访问
```

推送 `v*` 版本标签会触发[发布工作流](https://github.com/wangsendi/onesocks/blob/main/.github/workflows/release.yml)：运行测试、打包六个平台、生成 SHA-256 校验文件、上传多架构 GHCR 镜像并创建 GitHub Release。发布使用仓库自动提供的 `GITHUB_TOKEN`，权限为 `contents: write` 和 `packages: write`，无需单独配置镜像仓库密钥。首次创建 GHCR Package 后，仓库所有者可能需要在 Package 设置中将可见性改为 **Public**，才能匿名拉取镜像。

## 许可证

见 [LICENSE](LICENSE)。代理引擎使用 [sing-box](https://github.com/SagerNet/sing-box)，分发构建产物时也需遵守依赖的许可证。
