// Unit tests for the Tailscale tab's checks and its reading of
// `tailscale status --json`.
//
// The checks must agree with the assertions in modules/tailscale.nix: a value
// the form lets through has to build, and one it refuses would not. The bad
// values here are the ones tests/tailscale-eval.nix feeds the module.
import { test } from "node:test";
import assert from "node:assert/strict";

import { parseStatus, pendingRoutes, validateTailscale } from "./tailscale.ts";
import type { TailscaleSettings, TailscaleStatusJson } from "./types.ts";

const valid: TailscaleSettings = {
  enable: true,
  loginServer: "https://headscale.example.com",
  authKeyFile: "/etc/tailscale/authkey",
  hostname: "router",
  tags: ["tag:infra", "tag:subnet-router"],
  advertiseRoutes: ["192.168.50.0/24", "fd00:50::/64", "10.0.0.0/7"],
  advertiseExitNode: false,
  acceptRoutes: true,
};

const messages = (t: TailscaleSettings, tunnels = {}) =>
  validateTailscale({ ...valid, ...t }, tunnels).map((e) => `${e.field}: ${e.message}`);

const refuses = (t: TailscaleSettings, field: string, text: string) => {
  const got = messages(t);
  assert.equal(got.length, 1, `${JSON.stringify(t)} → ${JSON.stringify(got)}`);
  assert.ok(got[0]!.startsWith(`${field}: `) && got[0]!.includes(text), got[0]);
};

void test("validateTailscale accepts what the module accepts", () => {
  assert.deepEqual(messages({}), []);
  assert.deepEqual(messages({ loginServer: null, hostname: null, tags: [] }), []);
  for (const loginServer of [
    "http://10.0.0.5:8080",
    "https://[fd00::5]:8443/",
    "https://vpn.example.com/headscale",
  ]) {
    assert.deepEqual(messages({ loginServer }), [], loginServer);
  }
});

void test("validateTailscale checks nothing while Tailscale is off", () => {
  assert.deepEqual(
    validateTailscale({ enable: false, tags: ["bad"] }, { tailscale0: { listenPort: 41_641 } }),
    [],
  );
});

void test("validateTailscale names each bad value", () => {
  refuses({ authKeyFile: null }, "authKeyFile", "set the auth key file");
  refuses({ loginServer: "headscale.example.com" }, "loginServer", "headscale.example.com");
  refuses({ loginServer: "https://a b" }, "loginServer", "not an http");
  refuses({ hostname: "my router" }, "hostname", "my router");
  refuses({ tags: ["infra", "tag:1st", "tag:good"] }, "tags", "infra, tag:1st.");
  refuses({ advertiseRoutes: ["0.0.0.0/0", "::/0"] }, "advertiseRoutes", "exit node");
  refuses({ advertiseRoutes: ["lan", "192.168.50.1"] }, "advertiseRoutes", "lan, 192.168.50.1");
  refuses(
    { advertiseRoutes: ["192.168.50.5/24", "fd00:50::1/64"] },
    "advertiseRoutes",
    "192.168.50.5/24, fd00:50::1/64",
  );
});

void test("a key pasted as the path is refused without repeating it", () => {
  refuses({ authKeyFile: "tskey-auth-secret" }, "authKeyFile", "never the key itself");
  assert.ok(!messages({ authKeyFile: "tskey-auth-secret" }).join(" ").includes("tskey"));
});

void test("validateTailscale finds clashes with WireGuard tunnels", () => {
  assert.deepEqual(messages({}, { wg0: { listenPort: 51_820 } }), []);
  const got = messages({}, { tailscale0: { listenPort: 51_820 }, wg1: { listenPort: 41_641 } });
  assert.equal(got.length, 2);
  assert.match(got[0]!, /cannot be named tailscale0/);
  assert.match(got[1]!, /wg1 listens on UDP 41641/);
});

// ── Status ──────────────────────────────────────────────────────────────────
const connected: TailscaleStatusJson = {
  BackendState: "Running",
  TailscaleIPs: ["100.64.0.1", "fd7a:115c:a1e0::1"],
  Self: {
    HostName: "router",
    DNSName: "router.tailnet.example.",
    TailscaleIPs: ["100.64.0.1", "fd7a:115c:a1e0::1"],
    AllowedIPs: ["100.64.0.1/32", "fd7a:115c:a1e0::1/128", "192.168.50.0/24"],
    PrimaryRoutes: ["192.168.50.0/24"],
    Online: true,
  },
  Health: ["Some warning"],
  Peer: {
    "nodekey:c": { HostName: "zebra", TailscaleIPs: ["100.64.0.4"], Online: false },
    "nodekey:b": {
      HostName: "phone",
      DNSName: "phone.tailnet.example.",
      TailscaleIPs: ["100.64.0.3"],
      Online: true,
      Active: true,
      CurAddr: "",
      Relay: "fra",
    },
    "nodekey:a": {
      HostName: "laptop",
      OS: "linux",
      TailscaleIPs: ["100.64.0.2"],
      AllowedIPs: ["100.64.0.2/32", "10.9.0.0/24"],
      Online: true,
      Active: true,
      CurAddr: "203.0.113.7:41641",
      Relay: "fra",
    },
  },
};

void test("parseStatus: a connected node and its peers, online first", () => {
  const st = parseStatus(connected);
  assert.equal(st.state, "connected");
  assert.equal(st.name, "router.tailnet.example");
  assert.deepEqual(st.ips, ["100.64.0.1", "fd7a:115c:a1e0::1"]);
  assert.deepEqual(st.health, ["Some warning"]);
  assert.deepEqual(st.approvedRoutes, ["192.168.50.0/24"]);
  assert.deepEqual(
    st.peers.map((p) => [p.name, p.online, p.path, p.via, p.routes]),
    [
      ["laptop", true, "direct", "203.0.113.7:41641", ["10.9.0.0/24"]],
      ["phone.tailnet.example", true, "relayed", "fra", []],
      ["zebra", false, "idle", "", []],
    ],
  );
});

void test("parseStatus: a node that is not logged in has nulls for lists", () => {
  const st = parseStatus({
    BackendState: "NeedsLogin",
    TailscaleIPs: null,
    Self: { HostName: "router", DNSName: "", TailscaleIPs: null },
    Health: null,
    Peer: null,
  });
  assert.equal(st.state, "needsLogin");
  assert.equal(st.name, "router");
  assert.deepEqual([st.ips, st.health, st.approvedRoutes, st.peers], [[], [], [], []]);
});

void test("parseStatus: every other state, and one it does not know", () => {
  const state = (BackendState?: string) => parseStatus({ BackendState }).state;
  assert.equal(state("Starting"), "connecting");
  assert.equal(state("NoState"), "connecting");
  assert.equal(state("NeedsMachineAuth"), "needsApproval");
  assert.equal(state("Stopped"), "stopped");
  assert.equal(state("SomethingNew"), "unknown");
  assert.equal(state(), "unknown");
});

void test("pendingRoutes lists what the control server has not approved", () => {
  const st = parseStatus(connected);
  assert.deepEqual(pendingRoutes(st, { advertiseRoutes: ["192.168.50.0/24"] }), []);
  assert.deepEqual(
    pendingRoutes(st, {
      advertiseRoutes: ["192.168.50.0/24", "192.168.60.0/24"],
      advertiseExitNode: true,
    }),
    ["192.168.60.0/24", "exit node"],
  );
  // However the settings spell an IPv6 route.
  const v6 = parseStatus({
    BackendState: "Running",
    Self: { AllowedIPs: ["fd00:50::/64", "0.0.0.0/0", "::/0"] },
  });
  assert.deepEqual(
    pendingRoutes(v6, { advertiseRoutes: ["FD00:0050:0::/64"], advertiseExitNode: true }),
    [],
  );
});
