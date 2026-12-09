# OneSocks 架构

本文描述 OneSocks **当前实现**（as-built）：文中引用的路径、类型与常量均以仓库现有代码为准，不包含未落地的计划。功能与使用说明见 [README.md](../README.md)（中文：[README.zh-CN.md](../README.zh-CN.md)）。

## 1. 总览

OneSocks 是单个 Go 二进制：

- 一个 SOCKS5 端口，客户端用**用户名**选择出站节点；
- 一个本地 HTTP 端口，同时承载 JSON 管理 API 与内嵌 Web UI；
- [sing-box](https://github.com/SagerNet/sing-box) 作为协议内核——只负责出站拨号，不使用它的入站、路由与规则体系；
- SQLite 做持久化。

进程内只有核心常驻对象 `service.Manager`（`internal/service/service.go`）：它既是 SOCKS 侧的节点租约后端，也是 API 侧的订阅管理服务。装配全部发生在 `cmd/onesocks/main.go`：

```
config.Load ──► service.New(Factory: singbox.NewWithOptions)
                    │
     net.Listen(SOCKS) + net.Listen(API)
                    │
     socks.New(manager).Serve(socksCtx, socksListener)
     webui.New(api.New(manager, cfg)) ──► http.Server
     manager.Start()                      // 订阅刷新调度器
```

## 2. 数据流总览

```
订阅 URL 拉取 ─┐
粘贴文本导入 ──┼─► parser.Parse (internal/parser)          输出 domain.NodeSpec{Name, Outbound}
WARP 池注册 ───┘                                          （sing-box outbound JSON 对象）
                         │
                         ▼
            store.Subscription{Nodes []NodeSpec}
                         │ Manager.build (internal/service/service.go)
                         ▼
  engine.Node{ID, Outbound} ─► engine.Factory ─► singbox.NewWithOptions ─► box.Box（每代一个实例）
                         │
  aliases: username → nodeID（代内查表）
                         │
  SOCKS5 username ─► Manager.Acquire ─► generation.acquire ─► domain.Lease ─► 内核拨号
```

节点内容只有三个来源，全部汇入同一条解析管道（`parser.Parse` 是节点文档的唯一入口）：

1. **订阅拉取**：`Manager.fetch`（`internal/service/subscription.go`）下载 URL，响应头 `Subscription-Userinfo` 解析为流量信息（`internal/service/traffic.go`）；
2. **手动导入**：`Manager.ImportContent`（`internal/service/import.go`）解析粘贴文本，存为 `manual:<id>` 地址的订阅；
3. **WARP 注册**：`Manager.RegisterWARP`（`internal/service/warp.go`）注册身份后，由 `warp.PoolConf` 渲染成 WireGuard 配置文本再交给 parser。

**节点身份**：`domain.NodeID(订阅ID, 节点名) = "n_" + md5(订阅ID + "\x00" + 节点名)`（`internal/domain/domain.go`）。它是节点的主键、SOCKS 用户名、探测结果与禁用标记的 key，跨重启稳定。

**一次 SOCKS5 会话**（`internal/socks/handshake.go`）：

1. go-socks5 的用户名/密码认证阶段，`nodeAuthenticator.Valid` 先校验共享密码（配置了才查），随后立刻 `Backend.Acquire(username)` 拿到 `domain.Lease`——节点在认证时就被钉住，之后的命令解析失败也会在 defer 里归还租约；
2. CONNECT（`internal/socks/tcp.go`）或 UDP ASSOCIATE（`internal/socks/udp.go`）用租约拨号；
3. 域名目标不做本地解析（`remoteResolver` 返回 nil IP），原样交给所选节点。

## 3. 包职责

### cmd/onesocks — 装配与关停顺序

只做装配：加载配置 → 构建 Manager → 监听 → 启动 HTTP 与 SOCKS → 等信号。不放业务逻辑。

关停顺序是刻意安排的：先 cancel SOCKS（让所有 generation 租约归还），再 `httpServer.Shutdown`，最后 `manager.Close()` 统一等待旧内核退役。`/api/nodes/probe` 豁免 3 分钟请求总超时（`withRequestTimeout`）：批量探测是流式 NDJSON，改为按每次写入限 30 秒。

### internal/domain — 共享词汇表

纯类型与纯函数：`NodeSpec`、`ParseResult`、`NodeInfo`、`SubscriptionInfo`、`Status`、`Lease` 接口、`Error{Code, Message}`、`NodeID`/`UniqueNodes`。`Lease`（DialContext + Close）是 SOCKS/service 之间的唯一运行时契约；错误统一用带 `Code` 的 `domain.Error` 表达，由 api 层映射成 HTTP 状态。边界：不放任何 I/O 与第三方依赖。

### internal/config — 静态配置

YAML → `Config`，默认 `127.0.0.1:1080` / `127.0.0.1:8080` / `data_dir=data` / `probe_concurrency=16` / `node_ip_preference=auto`。订阅**不属于**配置文件——它们通过 API 管理并存 SQLite（包注释明确说明）。

### internal/parser — 输入文本 → NodeSpec

职责：把任意订阅文档转换成彼此独立的 sing-box outbound JSON 对象，并产出 warnings。唯一公开入口 `Parse([]byte) (domain.ParseResult, error)`。

- 分派顺序（`parser.go`）：可选的透明 base64 解码（解码结果必须重新通过 `looksLikeSubscription` 才被采用）→ 整体 JSON（`json.go`：sing-box / V2Ray / Xray；出现 `proxies` 键则回落 Clash）→ 逐行混排的 URI（`uri.go`）与服务商代理列表（`proxylist.go`）→ 其余整文档走 `documentFormats` 派发表（`wireguard.go` / `surge.go` / `proxylist.go` / `clash.go`）。
- 结构级校验：`supported` 协议白名单、`requiredNodeFields` 必填字段、`rejectLocalFiles`（订阅不得引用本地证书/密钥文件，含 v2ray-plugin 的 `cert`）、拒绝 `detour` 链式出站、vmess 缺省补 `security: auto`、端口区间转 `server_ports`。
- 边界：不做协议级参数校验（那是内核的事）；不保留策略组、规则、DNS；不递归拉取 proxy-providers；诊断信息刻意不包含 URI 凭据或源文档原文。

### internal/service — 代际运行时与订阅生命周期

核心包，按文件拆分职责：

| 文件 | 职责 |
| --- | --- |
| `service.go` | `Manager`、begin/end 更新令牌、`build`（state → generation）、`commit`/`publish`、`Acquire`、`Nodes`、`SetNodesEnabled`、`Status`、`Close` |
| `runtime.go` | generation / lease / trackedConn：引用计数、retire 排空、连接记账、TCP half-close 保留 |
| `subscription.go` | 订阅 CRUD、批量刷新/删除、`fetch`、刷新调度器（按持久化的 `last_attempt_at` 计算最近到期时间，`refreshWake` 单槽 channel 合并唤醒） |
| `import.go` | 手动导入（`manual:` 前缀） |
| `warp.go` | WARP 池注册与重建 |
| `probe.go` | 探测的薄适配层：校验/并发去重、诊断状态按节点身份缓存（`reconcileDiagnostics` 在每代发布时对齐）、持久化；执行逻辑委托 `internal/probe`，并为其实现 `Runtime`（`AcquireNode`） |
| `source.go` | 订阅内容来源抽象：`url`（HTTP 拉取）/ `manual`（导入，永不重取）/ `warp-pool`（注册时再生）三种实现，消除 URL 前缀特判 |
| `scheduler.go` | 更新调度：`Start`/`nextDue`/`refreshDue`，按订阅自身的 refresh_interval 计算到期时间 |
| `traffic.go` | `Subscription-Userinfo` 头解析 |

边界：不解析文档（调 parser）、不实现协议（调 engine）、不认识 SQL（调 store）。

### internal/probe — 节点探测执行

延迟（两轮 HEAD、以复用连接的第二轮为准）与出口 IP（POST 查询）的执行逻辑：按 kind 的超时预算（5s / 40s）、无环境代理或直连回退、可达的失败都作为节点数据返回而非错误。依赖方向是单向的：本包只依赖 `internal/domain`，通过 `Runtime` 接口（`AcquireNode`，由 service.Manager 用活跃 generation 的租约实现）获得按节点拨号的能力。批量调度 `Batch` 也在这里：槽位上限由调用方注入（`Slots`，API 传入共享的 `semaphore.Weighted`），先占槽再起 goroutine，排队中的任务不占 worker 或节点租约。NDJSON 流式输出与结果持久化留在 api / service。

### internal/engine 与 internal/engine/singbox — 内核封装

`internal/engine/engine.go` 只有三个类型：`Node{ID, Outbound}`、`Engine` 接口（`DialContext(ctx, nodeID, network, address)`）、`Factory`。service 只依赖这个抽象，测试可以注入假引擎。

`internal/engine/singbox/engine.go`：

- `Context()` 注册 OneSocks 用到的协议子集：出站协议全量（direct 只是内部传输依赖，从不作为可订阅节点暴露），外加若干入站协议；WireGuard 自 sing-box 1.12 起是 endpoint，单独走 endpoint registry。
- `NewWithOptions` 给每个节点的 JSON 补 `tag = nodeID`、可选 `bind_interface` 与 `domain_resolver`；WireGuard 移入 `endpoints` 数组并做本地地址去重（WARP 每个身份都是 `172.16.0.2/32`，同一实例内不能重复，冲突的 IPv4 由 `localAddressSet` 重排进 `172.16.<slot>.2`）。随后整份配置交给 `boxjson.UnmarshalContext` 解码——失败即 "outbound configuration rejected"。
- `DialContext` 按 tag 查 outbound、校验网络支持；为 server-first 协议冲刷延迟握手（`N.NeedHandshakeForWrite`）；对裸 TCP 协议（shadowsocks/vless/trojan/vmess 且无 plugin、无 transport）包装 `CloseWrite`，halfClose 表在构建时一次算好。
- 边界：不做节点选择策略、不做重试或故障转移——一次会话只对应一个节点。

### internal/socks — SOCKS5 端点

- `server.go`：`Backend` 接口（只有 `Acquire(username)`）与 accept 循环。
- `handshake.go`：认证即租约获取；`validateRequest` 用 `bufio.Reader.Peek` 预检请求头，把 BIND、空域名这类错误挡在认证响应里，且不消耗库已缓冲的字节；`remoteResolver` 保证域名目标不本地解析。
- `tcp.go`：CONNECT 双向拷贝，syscall 错误映射成 SOCKS5 reply code。
- `udp.go` / `udp_flow.go`：UDP ASSOCIATE——TCP 控制连接只承载生命周期信号，数据走本地 UDP relay；按目标地址分 flow（上限 128，每 flow 排队 8 包）；入口校验来源 IP 必须等于 TCP peer 并钉住客户端 UDP 端口；回包复用请求头按 SOCKS5 datagram 封装；空闲 2 分钟回收。
- 边界：不支持 BIND；不了解 service 内部结构，只通过 `Backend` 解耦。

### internal/store — SQLite 持久化

- `modernc.org/sqlite`（纯 Go），WAL + `synchronous(FULL)` + `MaxOpenConns(1)`；`Filename = "onesocks.db"`。
- `schema.sql` 经 `go:embed` 内嵌，`PRAGMA user_version` 迁移（2/3/4 → 5）。表：`subscriptions`、`nodes`（出站 JSON + `latency_json` / `ip_check_json` 列）、`node_settings`（见设计决策）、`app_state`（generation 计数）。
- `write` 辅助函数把每次变更与 generation 递增放进同一事务；`RecordFailure` 是唯一不推进 generation 的写路径（只更新失败时间与错误信息）。
- 语义：节点以 `(subscription_id, name)` 唯一；探测结果按节点身份存储，出站变化不清除（`putNodes` 与 `RecordProbe` 的注释说明了这个取舍）。

### internal/api — HTTP 管理 API

gin。包顶部的 `Service` 接口是它与 service 之间的全部契约。

- 中间件：Bearer token 常量时间比较、统一安全响应头。
- 错误映射集中在 `serviceError`：`invalid_input`→400、`not_found`→404、`conflict`→409、`fetch_failed`→502、`parse_failed`→422、`closed`→503、`canceled`→408。
- 批量探测 `probe.go`：调度委托 `internal/probe.Batch`（`semaphore.Weighted` 限并发，`probe_concurrency`），本包保留路由、NDJSON 逐行流式输出与每行的写超时，`wireResult` 把批次条目映射成前端解析的行格式。

### internal/webui — 内嵌 UI 与响应压缩

`go:embed dist/*`（前端构建产物，不入库，见第 6 节）。静态资产按内容生成强 ETag（sha256 前 12 字节）配 `Cache-Control: no-cache` 与 304；`gzipResponse`（`gzip.go`）对文本响应流式 gzip：内容类型排除表、204/304 与无 body 响应不打编码标、`WriteHeader` 时收回预压缩的 `Content-Length`、`Flush` 透传以保持 NDJSON 增量到达。`/api` 请求在 ServeMux 之前直接转发，避免其路径清洗产生重定向或改动路由。

### internal/warp — Cloudflare WARP 注册

唯一知道 Cloudflare 设备注册协议的地方：X25519 密钥生成 → POST 注册端点 → 解析 `client_id` / 隧道地址 / peer 公钥 → `Identity`。`PoolConf` 把身份渲染成 parser 可解析的 WireGuard 文本（节点 schema 的唯一权威仍是 parser）；`IdentitiesFromSpecs` 从已存节点反向恢复身份，使扩池不依赖原始配置文本。`MaxPerCall = 50`：注册端点对持续突发限速。

### internal/integration — 端到端测试（无生产代码）

只有 `_test.go`：把 api + service + singbox + socks 组装成真实调用链，并在内存里起 sing-box 入站当上游对端。

## 4. 关键设计决策

### 内核拥有校验

parser 只回答"结构上能不能导入"（白名单、必填字段、禁止本地文件引用、禁止链式出站），协议级校验完全交给 sing-box 的 options 解码与协议构造函数。依据是 `parser.go` 中 `rejectLocalFiles` 的注释："Other validation belongs to sing-box's actual options decoder and protocol constructors"。代价是部分错误推迟到构建 generation 时才暴露（`commit` 以 `engine_failed` 返回）；收益是协议 schema 只维护一份，parser 不会与上游漂移。

### 代际（generation）切换与排空

任何状态变更都构建一个**全新** generation（全新的 `box.Box` 实例），而不是原地修改配置：

- `commit`（`service.go`）顺序固定：build（失败不影响现有运行时）→ 持久化（generation 递增与数据同一事务）→ publish；
- `publish` 原子换 active，旧代 `retire`：立刻拒绝新租约，已持有的租约与连接继续用旧内核，直到引用归零，或 `DrainTimeout`（`main.go` 默认 5 分钟）兜底强关；
- `trackedConn` 记账让 `close` 能主动断开残留连接；`lease.DialContext` 把调用方 ctx 与 generation ctx 关联，旧代关闭时在途拨号立即取消；
- 关停路径（`main.go`）先撤 SOCKS 再关 HTTP，保证租约先归还，最后 `manager.Close` 统一 retire 所有代。

### 节点身份、别名与禁用

- 身份即 `n_` + md5，探测结果与禁用标记都挂在它上面，跨刷新、跨重启稳定。
- SOCKS 用户名接受两种拼写：机器 ID（优先）与 `订阅名-节点名` 显示别名；重名产生歧义时别名被置空，该名字只能改用机器 ID（`build` 内的 `alias` 闭包）。
- 禁用是"运行时排除 + 列表保留"：`Enabled=false` 的节点仍出现在 `Nodes()` 里，但不进 engine，用户名不再解析新会话；已持租约的会话继续到自然结束。

### node_settings 侧表保留禁用状态

`nodes` 表在每次订阅刷新时整批重建（`putNodes` 的 upsert + 删除消失项），而 enabled 标志必须跨刷新存活，因此放进独立的 `node_settings(node_id, enabled)`——`schema.sql` 里的表注释直接说明了这个原因。写入是幂等盲写：未知 ID 也落库，节点日后重现时设置自动重新生效。

### `manual:` 与 `warp://pool`——无拉取源的订阅

手动导入把内容直接存进订阅，URL 写成 `manual:<随机id>`：既保住 URL 唯一约束与冲突检查，又让 `fetch` 识别出"没有拉取源"——刷新只更新时间戳并返回提示（`ManualNoRefreshWarning`），调度器因 `refresh_interval="0"` 跳过它。`warp://pool` 同理：只由注册端点重建，刷新永不重新拉取。

### 更新串行化（单写者）

`begin`/`end` 用一个单槽 channel 做更新令牌：同一时刻只有一个变更在构建候选代，`publish` 因此可以假设换下的 active 就是最新代。`updating` 原子量透出给 `Status` 供 UI 显示。读路径（`Nodes` / `Status` / `Acquire` / `Subscriptions`）全部走 RLock 快照，不被写路径阻塞。

### gzip 与 ETag

见 `internal/webui` 一节。要点：gzip 包在最外层（API JSON 也受益，节点列表约缩小 9 倍），流式端点靠 `Flush` 透传保持增量；内嵌资产按二进制内容算强 ETag，`no-cache` + 304 让重复访问不再重新下载。

### 诊断按节点身份持久

延迟 / IP 探测结果以节点身份为 key 而非出站内容：供应商轮换入口服务器时出口不变，每次刷新后重测所有节点代价太高（`store.go` 注释）。代价是出站已变的节点可能展示旧配置下的数字——README 对此有明示，属于接受的折衷。

### 前端 zustand 单 store

`frontend/src/store.ts` 用一个 `create<StoreState>` 拿下全部状态（视图、数据、筛选、分页、对话框、探测进度），组件用 selector 订阅分片。它没有拆成多个 store：非 React 模块（`api.ts`、`probes.ts`、`nodes.ts`）直接 `useStore.getState()` / `useStore.setState()` 操作同一实例；`session` 计数器用来丢弃过期会话返回的响应。批量启停做乐观更新，失败时按行回滚 enabled 字段，不覆盖同时到达的探测结果。

### i18n 双字典

`frontend/src/i18n.ts`：zh-CN 字典是 source of truth，en-US 是镜像；无运行时依赖，`t()` 读模块级语言变量，store 在切换语言时调 `applyLang` 反向同步——这样 store 与 i18n 互不 import（避免循环依赖），store / api 等非组件模块也能出文案。

## 5. 扩展点

### 新增节点协议

四处，缺一不可：

1. `internal/parser/parser.go` 的 `supported` 白名单加入协议名；
2. 同文件 `requiredNodeFields` 声明该协议的必填字段（结构检查用）；
3. `internal/engine/singbox/engine.go` 的 `Context()` 注册 sing-box 对应构造器；endpoint 型协议（如 WireGuard）要进 endpoint registry，并在 `NewWithOptions` 里处理 `endpoints` 数组；
4. 各输入格式翻译器按需支持它：`uri.go` 的 scheme 分支、`clash.go` 的 `clashProxy.node`、`surge.go`、`v2ray.go`……README 声称的协议矩阵就是这些翻译器的并集。

可选：若新协议是"无 plugin、无 transport 的裸单连接 TCP"，把名字加进 `engine.go` 的 `rawTCP` halfClose 列表以保留 TCP half-close。

### 新增输入文档格式

在 `documentFormats` 派发表（`internal/parser/parser.go`）加一项：`claims(firstLine)` 判定 + `parse(data, lines)` 解析。**表顺序即优先级**：WireGuard 必须排在 Surge 之前，因为 Surge 的探测器会认领一切 `[section]` 头（表内注释即此警告）；表尾的 Clash 条目 claims 一切，是兜底。若新格式仍以 URI 行为主，应扩展 `parseURI` 而不是动派发表。

### 管理能力

扩展面是 `api.Service` 接口：service 增加方法 → `api.go` 增加路由 → 前端 `types.ts` / `api.ts` 增加形状。新增错误码时记得在 `serviceError` 补 HTTP 映射。

## 6. 前端分层

React 19 + antd 6 + zustand 5 + TypeScript，Vite 构建。

```
main.tsx ── antd ConfigProvider（主题 token、locale、暗色算法）
  └─ App.tsx ── 视图路由 boot / login / app（Shell），并挂载全部全局 Modal
       ├─ components/Shell.tsx ── 布局、导航、状态条
       ├─ components/NodesPage.tsx / SubscriptionsPage.tsx ── 两张数据表
       ├─ components/{Subscription,Import,Delete,Warp,Connection}Modal.tsx ── 表单与详情对话框
       └─ components/{BootPanel,LoginPanel,NoticeHost,ui}.tsx ── 启动、登录、通知与基础组件
```

与视图无关的数据层是纯 TS 模块：

| 模块 | 职责 |
| --- | --- |
| `types.ts` | API DTO 形状 |
| `api.ts` | fetch 封装：Bearer 注入、401 → `setUnauthorizedHandler`（store 注册的登出回调）、NDJSON 流式 `onItem` |
| `probes.ts` | 批量探测编排：AbortController、逐行合并结果进 store |
| `nodes.ts` | 过滤 / 排序纯函数（`filteredNodes`） |
| `utils.ts` | 展示格式化（字节、时长、国家名等） |
| `store.ts` | 唯一状态源（见设计决策） |
| `i18n.ts` | 双字典 |

构建链路：`vite.config.ts` 输出到 `../internal/webui/dist`，dev server 把 `/api` 代理到 `127.0.0.1:10802`。`make build` / `make test` / `make run` 先执行 `make ui`（npm ci + `tsc --noEmit` + vite build）；Go 侧 `go:embed` 缺产物会直接编译失败，防止用过期页面。

## 7. 边界（系统明确不做什么）

- 不导入策略组、规则、DNS 配置、链式出站与嵌套 proxy-providers；
- SOCKS5 不支持 BIND；UDP 透传要求节点本身支持 UDP，QUIC / HTTP/3 依赖客户端与节点两侧的 UDP；
- parser 不做协议级参数校验，错误可能推迟到内核构建时才出现；
- 单租户设计：一个可选的 SOCKS 共享密码 + 一个可选的 API token，没有用户体系。
