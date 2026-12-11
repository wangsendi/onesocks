export interface Config {
  socks_listen: string;
  api_listen: string;
  socks_password: string;
  api_token: string;
}

export interface Status {
  version: string;
  uptime_seconds: number;
  generation: number;
  ready: boolean;
  updating: boolean;
}

export interface LatencyResult {
  checked_at: string;
  milliseconds: number | null;
  error?: string;
}

export interface IPInfo {
  ip?: string;
  country?: string;
  country_code?: string;
  city?: string;
  lat?: number;
  lon?: number;
  asn?: number | string;
  org?: string;
  isp?: string;
  type?: string;
  vpn_provider_sources?: string[];
  is_vpn?: boolean | null;
  is_proxy?: boolean | null;
  is_tor?: boolean | null;
  is_relay?: boolean | null;
  is_hosting?: boolean | null;
  is_crawler?: boolean | null;
  is_satellite?: boolean | null;
  abuse_contact?: string;
  prefix?: string;
  prefix_holder?: string;
}

interface IPSignal {
  type: string;
  matched: boolean;
  weight?: number;
  detail?: string;
}

export interface IPReport {
  ip_info?: IPInfo;
  score?: number;
  verdict?: string;
  reputation?: string;
  confidence?: number;
  mode?: string;
  request_id?: string;
  signals?: IPSignal[];
  is_vpn?: boolean | null;
  is_proxy?: boolean | null;
  is_tor?: boolean | null;
  is_relay?: boolean | null;
  is_hosting?: boolean | null;
  is_crawler?: boolean | null;
  is_satellite?: boolean | null;
}

export interface IPCheckResult {
  checked_at: string;
  data?: IPReport;
  error?: string;
}

export interface SpeedResult {
  checked_at: string;
  // Backend contract: null (never omitted) when the check failed, mirroring
  // milliseconds on LatencyResult.
  mbps: number | null;
  bytes?: number;
  seconds?: number | null;
  error?: string;
}

export interface NodeInfo {
  id: string;
  username: string;
  name: string;
  protocol: string;
  subscription_id: string;
  // Backend contract: /api/nodes carries a runtime health label per node.
  // Optional so an older feed keeps rendering; the drawer hides "unknown".
  health?: string;
  // Backend contract: every /api/nodes item carries the enabled flag. The store
  // normalizes a missing flag to true so an older feed keeps nodes usable.
  enabled: boolean;
  // Backend contract: the chained-proxy (前置) target node id, absent or empty
  // when the node dials directly. The UI resolves it against the node list.
  detour?: string;
  latency?: LatencyResult | null;
  ip_check?: IPCheckResult | null;
  speed?: SpeedResult | null;
}

interface SubscriptionTraffic {
  upload_bytes?: number | null;
  download_bytes?: number | null;
  total_bytes?: number | null;
  expires_at?: string | null;
}

export interface SubscriptionInfo {
  id: string;
  name: string;
  url: string;
  refresh_interval: string;
  last_success_at?: string | null;
  last_error?: string;
  node_count: number;
  traffic?: SubscriptionTraffic | null;
}

export interface MutationResult {
  subscription: SubscriptionInfo;
  generation: number;
  warnings?: string[];
}

export interface NodeList {
  items: NodeInfo[];
  generation: number;
}

export interface SubscriptionList {
  items: SubscriptionInfo[];
}

export interface ProbeItem {
  id: string;
  node?: NodeInfo;
  error?: { code: string; message: string };
}

export type ProbeKind = "latency" | "ip-check" | "speed";
