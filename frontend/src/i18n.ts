// Minimal i18n layer: two dictionaries with the zh-CN copy as the source of
// truth and an en-US mirror. No runtime dependency; `t()` resolves against the
// module-level language, which the store keeps in sync with its own state so
// non-component modules (store, api, probes, utils) can translate too.

export type Lang = "zh" | "en";

const zh = {
  "a11y.skip": "跳到主要内容",

  "nav.nodes": "节点池",
  "nav.subscriptions": "订阅管理",

  "state.disconnected": "连接中断",
  "state.updating": "订阅更新中",
  "state.ready": "服务运行中",
  "state.preparing": "正在准备",
  "state.nodesUpdated": "节点已更新",

  "action.refreshList": "刷新列表",
  "action.toggleTheme": "切换深色模式",
  "action.switchLang": "切换语言",
  "action.logout": "退出",

  "duration.underMinute": "不到 1 分钟",
  "duration.minutes": "{m} 分钟",
  "duration.hoursMinutes": "{h} 小时 {m} 分钟",
  "duration.daysHours": "{d} 天 {h} 小时",
  "time.neverUpdated": "尚未更新",

  "search.placeholder": "搜索节点、IP 或地区",
  "filter.subscription": "按订阅筛选",
  "filter.allSubscriptions": "全部订阅",
  "filter.protocol": "协议",
  "filter.allProtocols": "全部协议",
  "filter.country": "国家/地区",
  "filter.allCountries": "全部地区",
  "filter.more": "更多筛选",
  "filter.latencyStatus": "延迟检测",
  "filter.ipStatus": "IP 检测",
  "filter.latencyMax": "延迟上限（ms）",
  "filter.scoreMax": "评分上限",
  "filter.unlimited": "不限",

  "probeStatus.all": "全部状态",
  "probeStatus.success": "成功",
  "probeStatus.failed": "失败",
  "probeStatus.untested": "未检测",

  "sort.aria": "节点排序",
  "sort.default": "默认排序",
  "sort.name": "名称排序",
  "sort.latencyAsc": "延迟从低到高",
  "sort.latencyDesc": "延迟从高到低",
  "sort.scoreAsc": "评分从低到高",
  "sort.scoreDesc": "评分从高到低",

  "action.cancel": "取消",
  "action.reset": "重置",
  "export.button": "导出（{count}）",
  "export.csv": "CSV 表格",
  "export.socks": "SOCKS5 链接",
  "export.json": "完整 JSON",
  "export.field.name": "节点名称",
  "export.field.username": "用户名",
  "export.field.subscription": "订阅",
  "export.field.subscriptionUrl": "订阅链接",
  "export.field.protocol": "协议",
  "export.field.socks": "SOCKS5 链接",
  "export.field.exitIP": "出口 IP",
  "export.field.country": "国家/地区",
  "export.field.city": "城市",
  "export.field.latency": "延迟(ms)",
  "export.field.score": "评分",
  "export.field.verdict": "风险结论",
  "export.field.reputation": "信誉",
  "export.field.latencyTime": "延迟检测时间",
  "export.field.latencyError": "延迟错误",
  "export.field.ipTime": "IP 检测时间",
  "export.field.ipError": "IP 检测错误",

  "probe.batchLatency": "批量延迟探测",
  "probe.batchIP": "批量 IP 检测",
  "probe.retest": "补测 IP（{count}）",
  "probe.retestTooltip": "只检测当前筛选范围内未检测或上次失败的节点，包含其他分页",
  "probe.stop": "停止检测",
  "probe.running": "检测中…",
  "probe.retestRunning": "补测中…",
  "probe.progress": "正在检测 {done} / {total}",
  "probe.stopped": "已停止 · {done} / {total}",
  "probe.done": "检测完成 · {success} 成功",
  "probe.doneFailed": " / {failed} 失败",
  "probe.noResult": "检测接口未返回结果",
  "probe.failedNotice": "检测失败：{message}",

  "col.node": "节点",
  "col.protocol": "协议",
  "col.subscription": "订阅",
  "col.ip": "IP",
  "col.region": "地区",
  "col.latency": "延迟",
  "col.score": "风险评分",
  "col.actions": "操作",
  "action.connect": "连接",
  "action.details": "详情",

  "empty.noNodes": "还没有节点",
  "empty.addFirstSubscription": "添加第一个订阅",
  "empty.noMatchingNodes": "没有匹配的节点",
  "empty.noSubscriptions": "还没有订阅",

  "sub.add": "添加订阅",
  "sub.addWarp": "注册 WARP",
  "sub.col.name": "订阅名称",
  "sub.col.url": "订阅链接",
  "sub.col.count": "节点",
  "sub.col.traffic": "流量 / 到期",
  "sub.col.sync": "同步状态",
  "sub.refresh": "刷新",
  "sub.edit": "编辑",
  "sub.delete": "删除",

  "traffic.none": "流量未提供",
  "traffic.remaining": "剩余 {size}",
  "traffic.used": "已用 {size}",
  "traffic.total": "总计 {size}",
  "traffic.totalMissing": "总额未提供",
  "traffic.usageMissing": "用量未提供",
  "traffic.expires": "到期 {time}",
  "traffic.expired": "已到期 · {time}",
  "traffic.expiryMissing": "到期时间未提供",
  "traffic.statsUpdated": "服务商统计，更新于 {time}",
  "traffic.upload": "上传 {size}",
  "traffic.download": "下载 {size}",
  "traffic.uploadMissing": "上传量未提供",
  "traffic.downloadMissing": "下载量未提供",

  "sync.failed": "更新失败",
  "sync.ok": "已同步",
  "sync.pending": "尚未同步",
  "sync.lastSuccess": "最近成功 {time}",

  "subForm.addTitle": "添加订阅",
  "subForm.editTitle": "编辑订阅",
  "subForm.save": "保存修改",
  "subForm.add": "添加并拉取",
  "subForm.url": "订阅链接",
  "subForm.urlRequired": "请输入订阅链接",
  "subForm.urlExtra": "支持 Clash / Mihomo、sing-box 和节点链接订阅，自动识别格式。",
  "subForm.name": "订阅名称（可选）",
  "subForm.namePlaceholderEdit": "订阅名称",
  "subForm.namePlaceholderAdd": "自动命名",
  "subForm.advanced": "更新设置",
  "subForm.interval": "自动更新间隔",

  "delete.title": "删除订阅",
  "delete.ok": "删除订阅",
  "delete.confirm": "确定删除「{name}」？",

  "warp.title": "注册 WARP 节点",
  "warp.ok": "注册并导入",
  "warp.count": "注册数量",
  "warp.countRequired": "请输入注册数量",
  "warp.help": "通过 Cloudflare 公开注册接口批量创建 WARP 身份，自动并入「WARP」订阅；已有节点会保留并顺延编号。",

  "detail.title": "节点详情",
  "detail.tabConnection": "连接配置",
  "detail.tabDiagnostics": "检测详情",
  "detail.username": "SOCKS5 用户名",
  "detail.address": "代理地址",
  "detail.password": "代理密码",
  "detail.previewLink": "连接链接",
  "detail.previewCurl": "测试命令",
  "detail.formatLink": "链接",
  "detail.copy": "复制",
  "detail.copyLink": "复制 SOCKS5 链接",
  "detail.copyCurl": "复制 curl 命令",

  "copy.success": "{label}已复制。",
  "copy.failed": "复制失败",
  "label.username": "用户名",
  "label.socksLink": "SOCKS5 链接",
  "label.curlCommand": "curl 命令",
  "connection.invalidAddress": "代理地址无效",

  "verdict.clean": "未发现明显代理特征",
  "verdict.suspicious": "存在可疑特征",
  "verdict.vpnLikely": "较明显的代理特征",
  "verdict.vpnDetected": "检测到代理 / VPN 特征",
  "reputation.allowlist": "白名单",
  "reputation.greylist": "灰名单",
  "reputation.blocklist": "黑名单",

  "flag.vpn": "VPN",
  "flag.proxy": "代理",
  "flag.tor": "Tor",
  "flag.relay": "中继",
  "flag.hosting": "托管 / 机房",
  "flag.crawler": "爬虫",
  "flag.satellite": "卫星网络",

  "field.verdict": "检测结论",
  "field.reputation": "信誉状态",
  "field.confidence": "置信值",
  "field.country": "国家 / 地区",
  "field.city": "城市",
  "field.coords": "经纬度",
  "field.asn": "自治系统",
  "field.org": "所属组织",
  "field.isp": "网络运营商",
  "field.netType": "网络类型",
  "field.vpnSources": "VPN 信息源",
  "field.isVpn": "基础 VPN 标记",
  "field.isProxy": "基础代理标记",
  "field.abuse": "滥用联系邮箱",
  "field.prefix": "所属网段",
  "field.prefixHolder": "网段持有者",
  "field.mode": "检测模式",
  "field.requestID": "请求编号",
  "field.yes": "是",
  "field.no": "否",

  "diag.latencyTitle": "HTTP 延迟",
  "diag.ipTitle": "出口 IP",
  "diag.latencyProbe": "延迟探测",
  "diag.ipCheck": "IP 检测",
  "diag.score": "风险评分",
  "diag.flags": "识别标签",
  "diag.signals": "评分依据",
  "diag.raw": "完整检测响应",
  "diag.untested": "未检测",
  "signal.matched": "已命中",
  "signal.unmatched": "未命中",
  "signal.weight": "权重 {weight}",
  "signal.weightMissing": "未提供",

  "boot.loading": "加载节点与订阅…",
  "boot.connecting": "正在连接服务",
  "boot.failed": "暂时无法连接服务",
  "boot.retry": "重新连接",

  "login.title": "登录管理后台",
  "login.token": "API token",
  "login.tokenRequired": "请输入 API token",
  "login.submit": "登录后台",

  "notice.listUpdated": "列表已更新。",
  "notice.loadFailed": "加载失败：{message}",
  "notice.subSaved": "订阅已保存。",
  "notice.subAdded": "已添加订阅，导入 {count} 个节点。",
  "notice.subDeleted": "订阅已删除。",
  "notice.warpDone": "已注册并导入，WARP 订阅现共 {count} 个节点。",
  "notice.subRefreshed": "订阅已刷新，共 {count} 个节点。",
  "notice.reloadFailed": "{message} 列表加载失败：{error}",
  "notice.exported": "已导出 {count} 个节点",
  "notice.exportFailed": "导出失败：{message}",

  "api.unauthorized": "需要登录",
  "api.tokenInvalid": "API token 无效",
  "api.requestFailed": "请求失败（HTTP {status}）",
  "api.invalidJSON": "服务返回了无效的 JSON。",
} as const;

export type MsgKey = keyof typeof zh;

type Dict = Record<MsgKey, string>;

const en: Dict = {
  "a11y.skip": "Skip to main content",

  "nav.nodes": "Nodes",
  "nav.subscriptions": "Subscriptions",

  "state.disconnected": "Disconnected",
  "state.updating": "Updating subscriptions",
  "state.ready": "Service running",
  "state.preparing": "Preparing",
  "state.nodesUpdated": "Nodes updated",

  "action.refreshList": "Refresh list",
  "action.toggleTheme": "Toggle dark mode",
  "action.switchLang": "Switch language",
  "action.logout": "Log out",

  "duration.underMinute": "less than a minute",
  "duration.minutes": "{m} min",
  "duration.hoursMinutes": "{h} h {m} min",
  "duration.daysHours": "{d} d {h} h",
  "time.neverUpdated": "Not updated yet",

  "search.placeholder": "Search nodes, IPs or regions",
  "filter.subscription": "Filter by subscription",
  "filter.allSubscriptions": "All subscriptions",
  "filter.protocol": "Protocol",
  "filter.allProtocols": "All protocols",
  "filter.country": "Country / region",
  "filter.allCountries": "All regions",
  "filter.more": "More filters",
  "filter.latencyStatus": "Latency check",
  "filter.ipStatus": "IP check",
  "filter.latencyMax": "Latency cap (ms)",
  "filter.scoreMax": "Score cap",
  "filter.unlimited": "Unlimited",

  "probeStatus.all": "All statuses",
  "probeStatus.success": "Success",
  "probeStatus.failed": "Failed",
  "probeStatus.untested": "Untested",

  "sort.aria": "Node sort",
  "sort.default": "Default order",
  "sort.name": "By name",
  "sort.latencyAsc": "Latency, low to high",
  "sort.latencyDesc": "Latency, high to low",
  "sort.scoreAsc": "Score, low to high",
  "sort.scoreDesc": "Score, high to low",

  "action.cancel": "Cancel",
  "action.reset": "Reset",
  "export.button": "Export ({count})",
  "export.csv": "CSV sheet",
  "export.socks": "SOCKS5 links",
  "export.json": "Full JSON",
  "export.field.name": "Node name",
  "export.field.username": "Username",
  "export.field.subscription": "Subscription",
  "export.field.subscriptionUrl": "Subscription URL",
  "export.field.protocol": "Protocol",
  "export.field.socks": "SOCKS5 link",
  "export.field.exitIP": "Exit IP",
  "export.field.country": "Country / region",
  "export.field.city": "City",
  "export.field.latency": "Latency (ms)",
  "export.field.score": "Score",
  "export.field.verdict": "Risk verdict",
  "export.field.reputation": "Reputation",
  "export.field.latencyTime": "Latency checked at",
  "export.field.latencyError": "Latency error",
  "export.field.ipTime": "IP check time",
  "export.field.ipError": "IP check error",

  "probe.batchLatency": "Batch latency check",
  "probe.batchIP": "Batch IP check",
  "probe.retest": "Recheck IPs ({count})",
  "probe.retestTooltip": "Only rechecks untested or failed nodes inside the current filter, across all pages",
  "probe.stop": "Stop checks",
  "probe.running": "Checking…",
  "probe.retestRunning": "Rechecking…",
  "probe.progress": "Checking {done} / {total}",
  "probe.stopped": "Stopped · {done} / {total}",
  "probe.done": "Finished · {success} succeeded",
  "probe.doneFailed": " / {failed} failed",
  "probe.noResult": "The check API returned no result",
  "probe.failedNotice": "Check failed: {message}",

  "col.node": "Node",
  "col.protocol": "Protocol",
  "col.subscription": "Subscription",
  "col.ip": "IP",
  "col.region": "Region",
  "col.latency": "Latency",
  "col.score": "Risk score",
  "col.actions": "Actions",
  "action.connect": "Connect",
  "action.details": "Details",

  "empty.noNodes": "No nodes yet",
  "empty.addFirstSubscription": "Add your first subscription",
  "empty.noMatchingNodes": "No matching nodes",
  "empty.noSubscriptions": "No subscriptions yet",

  "sub.add": "Add subscription",
  "sub.addWarp": "Register WARP",
  "sub.col.name": "Name",
  "sub.col.url": "Subscription URL",
  "sub.col.count": "Nodes",
  "sub.col.traffic": "Traffic / expiry",
  "sub.col.sync": "Sync status",
  "sub.refresh": "Refresh",
  "sub.edit": "Edit",
  "sub.delete": "Delete",

  "traffic.none": "No traffic info",
  "traffic.remaining": "{size} left",
  "traffic.used": "{size} used",
  "traffic.total": "{size} total",
  "traffic.totalMissing": "No quota provided",
  "traffic.usageMissing": "No usage info",
  "traffic.expires": "Expires {time}",
  "traffic.expired": "Expired · {time}",
  "traffic.expiryMissing": "No expiry info",
  "traffic.statsUpdated": "Provider stats, updated {time}",
  "traffic.upload": "Up {size}",
  "traffic.download": "Down {size}",
  "traffic.uploadMissing": "No upload info",
  "traffic.downloadMissing": "No download info",

  "sync.failed": "Update failed",
  "sync.ok": "Synced",
  "sync.pending": "Not synced yet",
  "sync.lastSuccess": "Last success {time}",

  "subForm.addTitle": "Add subscription",
  "subForm.editTitle": "Edit subscription",
  "subForm.save": "Save changes",
  "subForm.add": "Add and fetch",
  "subForm.url": "Subscription URL",
  "subForm.urlRequired": "Enter a subscription URL",
  "subForm.urlExtra": "Supports Clash / Mihomo, sing-box and node links; the format is detected automatically.",
  "subForm.name": "Name (optional)",
  "subForm.namePlaceholderEdit": "Subscription name",
  "subForm.namePlaceholderAdd": "Auto-named",
  "subForm.advanced": "Update settings",
  "subForm.interval": "Auto-refresh interval",

  "delete.title": "Delete subscription",
  "delete.ok": "Delete subscription",
  "delete.confirm": "Delete “{name}”?",

  "warp.title": "Register WARP nodes",
  "warp.ok": "Register and import",
  "warp.count": "Count to register",
  "warp.countRequired": "Enter a count to register",
  "warp.help": "Creates WARP identities in bulk through the public Cloudflare API and imports them into the “WARP” subscription; existing nodes are kept and numbering continues.",

  "detail.title": "Node details",
  "detail.tabConnection": "Connection",
  "detail.tabDiagnostics": "Diagnostics",
  "detail.username": "SOCKS5 username",
  "detail.address": "Proxy address",
  "detail.password": "Proxy password",
  "detail.previewLink": "Connection link",
  "detail.previewCurl": "Test command",
  "detail.formatLink": "Link",
  "detail.copy": "Copy",
  "detail.copyLink": "Copy SOCKS5 link",
  "detail.copyCurl": "Copy curl command",

  "copy.success": "{label} copied.",
  "copy.failed": "Copy failed",
  "label.username": "Username",
  "label.socksLink": "SOCKS5 link",
  "label.curlCommand": "curl command",
  "connection.invalidAddress": "Invalid proxy address",

  "verdict.clean": "No obvious proxy traits",
  "verdict.suspicious": "Suspicious traits",
  "verdict.vpnLikely": "Clear proxy traits",
  "verdict.vpnDetected": "Proxy / VPN traits detected",
  "reputation.allowlist": "Allowlist",
  "reputation.greylist": "Greylist",
  "reputation.blocklist": "Blocklist",

  "flag.vpn": "VPN",
  "flag.proxy": "Proxy",
  "flag.tor": "Tor",
  "flag.relay": "Relay",
  "flag.hosting": "Hosting / datacenter",
  "flag.crawler": "Crawler",
  "flag.satellite": "Satellite network",

  "field.verdict": "Verdict",
  "field.reputation": "Reputation",
  "field.confidence": "Confidence",
  "field.country": "Country / region",
  "field.city": "City",
  "field.coords": "Coordinates",
  "field.asn": "Autonomous system",
  "field.org": "Organization",
  "field.isp": "ISP",
  "field.netType": "Network type",
  "field.vpnSources": "VPN sources",
  "field.isVpn": "Base VPN flag",
  "field.isProxy": "Base proxy flag",
  "field.abuse": "Abuse contact",
  "field.prefix": "Network prefix",
  "field.prefixHolder": "Prefix holder",
  "field.mode": "Check mode",
  "field.requestID": "Request ID",
  "field.yes": "Yes",
  "field.no": "No",

  "diag.latencyTitle": "HTTP latency",
  "diag.ipTitle": "Exit IP",
  "diag.latencyProbe": "Latency check",
  "diag.ipCheck": "IP check",
  "diag.score": "Risk score",
  "diag.flags": "Detection flags",
  "diag.signals": "Score signals",
  "diag.raw": "Full check response",
  "diag.untested": "Untested",
  "signal.matched": "Matched",
  "signal.unmatched": "Not matched",
  "signal.weight": "Weight {weight}",
  "signal.weightMissing": "Not provided",

  "boot.loading": "Loading nodes and subscriptions…",
  "boot.connecting": "Connecting to the service",
  "boot.failed": "Cannot reach the service right now",
  "boot.retry": "Reconnect",

  "login.title": "Log in to the admin panel",
  "login.token": "API token",
  "login.tokenRequired": "Enter the API token",
  "login.submit": "Log in",

  "notice.listUpdated": "List updated.",
  "notice.loadFailed": "Failed to load: {message}",
  "notice.subSaved": "Subscription saved.",
  "notice.subAdded": "Subscription added, {count} nodes imported.",
  "notice.subDeleted": "Subscription deleted.",
  "notice.warpDone": "Registered and imported; the WARP subscription now has {count} nodes.",
  "notice.subRefreshed": "Subscription refreshed, {count} nodes in total.",
  "notice.reloadFailed": "{message} Failed to reload the list: {error}",
  "notice.exported": "Exported {count} nodes",
  "notice.exportFailed": "Export failed: {message}",

  "api.unauthorized": "Login required",
  "api.tokenInvalid": "Invalid API token",
  "api.requestFailed": "Request failed (HTTP {status})",
  "api.invalidJSON": "The service returned invalid JSON.",
};

const dictionaries: Record<Lang, Dict> = { zh, en };

const langKey = "onesocks.lang";

// Initial language: the saved preference wins, otherwise the browser locale.
function detectLang(): Lang {
  try {
    const saved = localStorage.getItem(langKey);
    if (saved === "zh" || saved === "en") return saved;
  } catch {
    /* Fall back to the browser locale below. */
  }
  return navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en";
}

let current: Lang = detectLang();

export function currentLang(): Lang {
  return current;
}

// The store calls this whenever its language state changes, so `t()` stays in
// sync without importing the store (which would create an import cycle).
export function applyLang(lang: Lang): void {
  current = lang;
  try {
    localStorage.setItem(langKey, lang);
  } catch {
    /* The choice still applies for this session. */
  }
}

export function t(key: MsgKey, params?: Record<string, string | number>): string {
  const template = dictionaries[current][key];
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) => (name in params ? String(params[name]) : match));
}

export function intlLocale(): string {
  return current === "en" ? "en-US" : "zh-CN";
}
