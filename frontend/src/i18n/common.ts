// Common messages: app shell, session, boot/login, shared labels.

export const commonZh = {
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

  "action.cancel": "取消",
  "action.reset": "重置",

  "copy.success": "{label}已复制。",
  "copy.failed": "复制失败",
  "label.username": "用户名",
  "label.socksLink": "SOCKS5 链接",
  "label.curlCommand": "curl 命令",
  "connection.invalidAddress": "代理地址无效",

  "boot.loading": "加载节点与订阅…",
  "boot.connecting": "正在连接服务",
  "boot.failed": "暂时无法连接服务",
  "boot.retry": "重新连接",

  "login.title": "登录管理后台",
  "login.token": "API token",
  "login.tokenRequired": "请输入 API token",
  "login.submit": "登录后台",

  "api.unauthorized": "需要登录",
  "api.tokenInvalid": "API token 无效",
  "api.requestFailed": "请求失败（HTTP {status}）",
  "api.invalidJSON": "服务返回了无效的 JSON。",
} as const;

export const commonEn: Record<keyof typeof commonZh, string> = {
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

  "action.cancel": "Cancel",
  "action.reset": "Reset",

  "copy.success": "{label} copied.",
  "copy.failed": "Copy failed",
  "label.username": "Username",
  "label.socksLink": "SOCKS5 link",
  "label.curlCommand": "curl command",
  "connection.invalidAddress": "Invalid proxy address",

  "boot.loading": "Loading nodes and subscriptions…",
  "boot.connecting": "Connecting to the service",
  "boot.failed": "Cannot reach the service right now",
  "boot.retry": "Reconnect",

  "login.title": "Log in to the admin panel",
  "login.token": "API token",
  "login.tokenRequired": "Enter the API token",
  "login.submit": "Log in",

  "api.unauthorized": "Login required",
  "api.tokenInvalid": "Invalid API token",
  "api.requestFailed": "Request failed (HTTP {status})",
  "api.invalidJSON": "The service returned invalid JSON.",
};
