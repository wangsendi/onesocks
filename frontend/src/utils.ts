import { intlLocale, t } from "./i18n";
import type { StoreState } from "./store";
import type { IPCheckResult, IPInfo, IPReport, LatencyResult, NodeInfo } from "./types";

// Uptime renders as a running clock (00:00:00 style, hours uncapped) —
// terser and unambiguous next to the service state pill.
export function formatUptime(seconds: number): string {
  const total = Math.max(0, Math.floor(seconds));
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(Math.floor(total / 3600))}:${pad(Math.floor((total % 3600) / 60))}:${pad(total % 60)}`;
}

export function duration(seconds: number): string {
  const minutes = Math.floor(Math.max(0, seconds) / 60);
  if (minutes < 1) return t("duration.underMinute");
  if (minutes < 60) return t("duration.minutes", { m: minutes });
  if (minutes < 1440) return t("duration.hoursMinutes", { h: Math.floor(minutes / 60), m: minutes % 60 });
  return t("duration.daysHours", { d: Math.floor(minutes / 1440), h: Math.floor((minutes % 1440) / 60) });
}

export function dateTime(value?: string | null): string {
  if (!value) return t("time.neverUpdated");
  return new Date(value).toLocaleString(intlLocale(), { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

export function formatBytes(value: number): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  const index = value > 0 ? Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1) : 0;
  return new Intl.NumberFormat(intlLocale(), { maximumFractionDigits: 2 }).format(value / 1024 ** index) + " " + units[index];
}

export function countryName(info?: IPInfo | null): string {
  if (!info) return "—";
  try {
    return new Intl.DisplayNames(["zh-CN"], { type: "region" }).of(info.country_code || "") || info.country || "—";
  } catch {
    return info.country || info.country_code || "—";
  }
}

export function scoreText(data?: IPReport | null): string {
  return typeof data?.score === "number" ? String(data.score) : "—";
}

function shellQuote(value: string): string {
  return "'" + value.replace(/'/g, "'\"'\"'") + "'";
}

export function defaultAddress(address: string): string {
  try {
    const url = new URL("socks5://" + address);
    if (["0.0.0.0", "[::]"].includes(url.hostname)) url.hostname = location.hostname;
    return url.host;
  } catch {
    return address;
  }
}

export function sourceName(state: StoreState, id: string): string {
  return state.subscriptions.find((item) => item.id === id)?.name || id;
}

// Manual imports carry a pseudo URL ("manual:<id>") instead of a fetch source;
// the UI shows a localized label wherever the raw value would be confusing.
export function isManualImport(url: string): boolean {
  return url.startsWith("manual:");
}

export function nodeName(state: StoreState, node: NodeInfo): string {
  const prefix = sourceName(state, node.subscription_id) + "-";
  return node.name.startsWith(prefix) ? node.name.slice(prefix.length) : node.name;
}

export function ipReport(node: NodeInfo): IPReport | null {
  return node.ip_check?.error ? null : (node.ip_check?.data ?? null);
}

export function nodeLatency(node: NodeInfo): number | null {
  return !node.latency?.error && typeof node.latency?.milliseconds === "number" ? node.latency.milliseconds : null;
}

export function nodeScore(node: NodeInfo): number | null {
  const score = ipReport(node)?.score;
  return typeof score === "number" ? score : null;
}

export function probeState(result?: LatencyResult | IPCheckResult | null): "success" | "failed" | "untested" {
  return !result ? "untested" : result.error ? "failed" : "success";
}

export function probePending(state: StoreState, id: string, kind: string): boolean {
  return Boolean(state.probes[id + ":" + kind]);
}

export function connectionValues(
  node: NodeInfo,
  socksAddress: string,
  socksPassword: string,
  configuredPassword?: string,
): { link: string; curl: string } {
  let address: URL | undefined;
  try {
    address = new URL("socks5://" + socksAddress.trim());
  } catch {
    /* Reported as an invalid address below. */
  }
  if (
    !address?.hostname ||
    !address.port ||
    address.username ||
    address.password ||
    address.search ||
    address.hash ||
    (address.pathname && address.pathname !== "/")
  ) {
    throw new Error(t("connection.invalidAddress"));
  }
  const password = socksPassword || configuredPassword || "anything";
  const link = `socks5://${encodeURIComponent(node.username)}:${encodeURIComponent(password)}@${address.host}`;
  const command =
    "curl --proxy " +
    shellQuote("socks5h://" + address.host) +
    " \\\n  --proxy-user " +
    shellQuote(node.username + ":" + password) +
    " \\\n  https://ipinfo.io/json";
  return { link, curl: command };
}

export async function copyText(
  value: string,
  label: string,
  setHint: (message: string, failed: boolean) => void,
  input?: HTMLInputElement | HTMLTextAreaElement | null,
) {
  if (!value) return;
  let copied = false;
  try {
    await navigator.clipboard.writeText(value);
    copied = true;
  } catch {
    if (input) {
      const focused = document.activeElement;
      const { selectionStart, selectionEnd } = input;
      try {
        input.focus({ preventScroll: true });
        input.select();
        copied = document.execCommand("copy");
      } catch {
        /* Clipboard blocked; the hint below reports it. */
      } finally {
        input.setSelectionRange(selectionStart, selectionEnd);
        (focused as HTMLElement | null)?.focus?.({ preventScroll: true });
      }
    }
  }
  setHint(copied ? t("copy.success", { label }) : t("copy.failed"), !copied);
}
