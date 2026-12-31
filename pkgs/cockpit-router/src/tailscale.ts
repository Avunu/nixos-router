// Network → Tailscale: the checks its form makes, and `tailscale status --json`
// reduced to what the page shows. Free of the `cockpit` global, so `node --test`
// can import it (tailscale.test.ts); tailscale-tab.tsx does the rest.
import { hasHostBits, isPrefix, parseIPv6 } from "./ip-math.ts";
import type { TailscaleSettings, TailscaleStatusJson } from "./types.ts";

export const TAILSCALE_UNIT = "router-tailscale.service";
export const DEFAULT_AUTH_KEY_FILE = "/etc/router/secrets/tailscale-auth.key";
// The interface and port modules/topology.nix reserves for Tailscale.
const TAILSCALE_INTERFACE = "tailscale0";
const TAILSCALE_PORT = 41_641;

// ── Validation ──────────────────────────────────────────────────────────────
// Mirrors the assertions in modules/tailscale.nix, so the page can say what is
// wrong before a rebuild fails on it.
const LOGIN_SERVER_RE =
  /^https?:\/\/(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::\d{1,5})?(?:\/[A-Za-z0-9._~/-]*)?$/;
const NODE_NAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const TAG_RE = /^tag:[A-Za-z][A-Za-z0-9-]*$/;

export type TailscaleField =
  | "authKeyFile"
  | "loginServer"
  | "hostname"
  | "tags"
  | "advertiseRoutes"
  | "wireguard";

export interface TailscaleError {
  field: TailscaleField;
  message: string;
}

export function validateTailscale(
  t: TailscaleSettings,
  tunnels: Record<string, { listenPort?: number }>,
): TailscaleError[] {
  const errs: TailscaleError[] = [];
  if (!t.enable) {
    return errs;
  }
  const add = (field: TailscaleField, message: string) => errs.push({ field, message });

  // The path is not repeated in the message: what was entered may be the key.
  if (!t.authKeyFile) {
    add("authKeyFile", "Tailscale: set the auth key file.");
  } else if (!t.authKeyFile.startsWith("/")) {
    add(
      "authKeyFile",
      "Tailscale: the auth key file must be an absolute path, never the key itself.",
    );
  }
  if (t.loginServer != null && !LOGIN_SERVER_RE.test(t.loginServer)) {
    add(
      "loginServer",
      `Tailscale: "${t.loginServer}" is not an http:// or https:// URL. Leave the login server empty for Tailscale's own service.`,
    );
  }
  if (t.hostname != null && !NODE_NAME_RE.test(t.hostname)) {
    add(
      "hostname",
      `Tailscale: "${t.hostname}" is not a host name. Use letters, digits and inner hyphens.`,
    );
  }
  const badTags = (t.tags ?? []).filter((x) => !TAG_RE.test(x));
  if (badTags.length > 0) {
    add("tags", `Tailscale: a tag is written tag:name, such as tag:infra: ${badTags.join(", ")}.`);
  }

  const routes = t.advertiseRoutes ?? [];
  const isDefault = (r: string) => r.endsWith("/0");
  const isRoute = (r: string) => r.includes("/") && isPrefix(r);
  if (routes.some((r) => isDefault(r))) {
    add(
      "advertiseRoutes",
      "Tailscale: to offer a default route, turn on the exit node instead of advertising it.",
    );
  }
  const malformed = routes.filter((r) => !isDefault(r) && !isRoute(r));
  if (malformed.length > 0) {
    add(
      "advertiseRoutes",
      `Tailscale: not a subnet with its prefix length, such as 192.168.1.0/24: ${malformed.join(", ")}.`,
    );
  }
  const hosts = routes.filter((r) => isRoute(r) && hasHostBits(r));
  if (hosts.length > 0) {
    add(
      "advertiseRoutes",
      `Tailscale: names a host, not a subnet. Clear the bits after the prefix length: ${hosts.join(", ")}.`,
    );
  }

  if (TAILSCALE_INTERFACE in tunnels) {
    add(
      "wireguard",
      `WireGuard: a tunnel cannot be named ${TAILSCALE_INTERFACE} while Tailscale is on.`,
    );
  }
  for (const [name, tunnel] of Object.entries(tunnels)) {
    if (tunnel.listenPort === TAILSCALE_PORT) {
      add(
        "wireguard",
        `WireGuard: ${name} listens on UDP ${TAILSCALE_PORT}, which Tailscale uses. Give it another port.`,
      );
    }
  }
  return errs;
}

// ── Status ──────────────────────────────────────────────────────────────────
export type TailscaleState =
  | "connected"
  | "connecting"
  | "needsLogin"
  | "needsApproval"
  | "stopped"
  | "unknown";

const STATES: Record<string, TailscaleState> = {
  Running: "connected",
  Starting: "connecting",
  NoState: "connecting",
  NeedsLogin: "needsLogin",
  NeedsMachineAuth: "needsApproval",
  Stopped: "stopped",
};

export interface TailscalePeer {
  id: string;
  name: string;
  os: string;
  ips: string[];
  online: boolean;
  // Meaningful while there is traffic: a peer nothing talks to has no path.
  path: "direct" | "relayed" | "idle";
  // The peer's address when direct, the relay's name when relayed.
  via: string;
  routes: string[];
}

export interface TailscaleStatus {
  state: TailscaleState;
  name: string;
  ips: string[];
  health: string[];
  // Routes the control server lets this node serve, default routes included.
  approvedRoutes: string[];
  peers: TailscalePeer[];
}

// "router.tailnet.example." → "router.tailnet.example"
const withoutDot = (name: string) => name.replace(/\.$/, "");

const isNodeAddress = (route: string, ips: string[]) =>
  ips.some((ip) => route === `${ip}/32` || route === `${ip}/128`);

function parsePeer(id: string, p: NonNullable<TailscaleStatusJson["Self"]>): TailscalePeer {
  const ips = p.TailscaleIPs ?? [];
  const path = p.CurAddr ? "direct" : p.Active && p.Relay ? "relayed" : "idle";
  return {
    id,
    name: withoutDot(p.DNSName ?? "") || p.HostName || ips[0] || id,
    os: p.OS ?? "",
    ips,
    online: Boolean(p.Online),
    path,
    via: path === "direct" ? (p.CurAddr ?? "") : path === "relayed" ? (p.Relay ?? "") : "",
    routes: (p.AllowedIPs ?? []).filter((r) => !isNodeAddress(r, ips)),
  };
}

// Peers online first, then by name.
export function parseStatus(json: TailscaleStatusJson): TailscaleStatus {
  const self = parsePeer("self", json.Self ?? {});
  return {
    state: STATES[json.BackendState ?? ""] ?? "unknown",
    name: json.Self ? self.name : "",
    ips: json.TailscaleIPs ?? self.ips,
    health: json.Health ?? [],
    approvedRoutes: [...new Set([...self.routes, ...(json.Self?.PrimaryRoutes ?? [])])],
    peers: Object.entries(json.Peer ?? {})
      .map(([id, p]) => parsePeer(id, p))
      .toSorted((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name)),
  };
}

// One spelling per prefix: the settings hold an IPv6 route as typed, the
// status in compressed form.
function routeKey(route: string): string {
  const [address = "", length = ""] = route.split("/");
  const hextets = parseIPv6(address);
  return hextets ? `${hextets.join(":")}/${length}` : route;
}

// The advertised routes the control server has not let through. The two halves
// of an exit node are one approval, listed as "exit node".
export function pendingRoutes(
  status: TailscaleStatus,
  applied: Pick<TailscaleSettings, "advertiseRoutes" | "advertiseExitNode">,
): string[] {
  const approved = new Set(status.approvedRoutes.map((r) => routeKey(r)));
  const pending = (applied.advertiseRoutes ?? []).filter((r) => !approved.has(routeKey(r)));
  if (applied.advertiseExitNode && !approved.has("0.0.0.0/0")) {
    pending.push("exit node");
  }
  return pending;
}
