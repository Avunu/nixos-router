# Eval-only regression check — the Tailscale / Headscale node.
#
# router.tailscale turns into a `tailscale up` command line, a set of firewall
# rules and entries in the lists of internal networks. A mistake in any of
# them is silent: tailscaled runs, the unit is green, and a subnet nobody
# forwards (or an exit node without IPv6 NAT) is just unreachable.
# tests/tailscale.nix proves it on a real tailnet; this pins what is generated,
# has nftables parse it, and checks that every bad setting is rejected with a
# message naming it.
#
# The login script decides when to spend the auth key, which is often
# single-use, so it is run here for real against a fake `tailscale`: the key is
# used when the node is logged out or its login server or tags changed, and
# never otherwise, not twice for a re-login that may have gone through, and only
# its path is ever put on a command line. Going back to the old settings while
# such a re-login is open takes a forced login as well.
{
  pkgs,
  routerModule,
  baseSettings,
}:
let
  inherit (pkgs) lib;

  evalWith =
    extra:
    (import "${pkgs.path}/nixos/lib/eval-config.nix" {
      inherit (pkgs.stdenv.hostPlatform) system;
      modules = [
        routerModule
        (
          { lib, ... }:
          {
            config = lib.mkMerge [
              { router = lib.mkDefault baseSettings; }
              {
                router.wan.interface = "eth1";
                router.wan.vlan = null;
                router.lan.interfaces = [ "eth2" ];
                router.cockpit.enable = true;
                disko.enableConfig = lib.mkForce false;
                boot.loader.systemd-boot.enable = lib.mkForce false;
                boot.loader.grub.enable = lib.mkForce false;
                fileSystems."/" = {
                  device = "/dev/vda";
                  fsType = "ext4";
                };
              }
              extra
            ];
          }
        )
      ];
    }).config;

  # A subnet router on Headscale, with the LAN itself among its routes.
  example = {
    enable = true;
    loginServer = "https://headscale.example.com";
    authKeyFile = "/etc/tailscale/authkey";
    hostname = "router";
    tags = [
      "tag:subnet-router"
      "tag:infra"
    ];
    advertiseRoutes = [
      "10.48.4.0/24"
      "192.168.50.0/24"
      "fd00:50::/64"
    ];
    advertiseExitNode = false;
    acceptRoutes = true;
  };
  sys = evalWith { router.tailscale = example; };

  # An exit node on Tailscale's own service, beside a WireGuard tunnel.
  exitNode = evalWith {
    router.tailscale = {
      enable = true;
      authKeyFile = "/etc/tailscale/authkey";
      advertiseExitNode = true;
    };
    router.wireguard.wg0 = {
      address = "10.100.0.1/24";
      privateKeyFile = "/etc/wireguard/wg0.key";
    };
  };

  off = evalWith { };

  failedAssertions = c: map (a: a.message) (lib.filter (a: !a.assertion) c.assertions);

  # Every misconfiguration that can share an evaluation, as in
  # port-forwards-eval.nix.
  bad = evalWith {
    router.tailscale = {
      enable = true;
      authKeyFile = "tskey-auth-pasted-by-mistake";
      loginServer = "headscale.example.com";
      hostname = "my router";
      tags = [
        "infra"
        "tag:1st"
        "tag:good"
      ];
      advertiseRoutes = [
        "0.0.0.0/0"
        "::/0"
        "lan"
        "192.168.50.1"
        "192.168.50.5/24"
        "10.0.0.0/7"
        "fd00:50::1/64"
        "192.168.60.0/24"
      ];
    };
    router.wireguard = {
      tailscale0 = {
        address = "10.100.0.1/24";
        privateKeyFile = "/etc/wireguard/tailscale0.key";
      };
      wg1 = {
        address = "10.100.1.1/24";
        listenPort = 41641;
        privateKeyFile = "/etc/wireguard/wg1.key";
      };
    };
  };
  badMessages = failedAssertions bad;
  noKey = evalWith { router.tailscale.enable = true; };

  rejects = name: want: {
    inherit name;
    ok = lib.any (lib.hasInfix want) badMessages;
    detail = "want an assertion containing '${want}', got: ${lib.concatStringsSep " | " badMessages}";
  };

  rulesetOf = c: c.networking.nftables.ruleset;
  has = c: s: lib.hasInfix s (rulesetOf c);
  wan = sys.router._internal.wanIf;
  # Each nftables unit's rules script: its checkPhase runs `nft --check` over
  # the ruleset (see port-forwards-eval.nix).
  rulesScripts = map (c: lib.elemAt c.systemd.services.nftables.serviceConfig.ExecStart 1) [
    sys
    exitNode
  ];

  dnsAcl =
    c:
    lib.splitString "," (builtins.fromJSON (
      builtins.unsafeDiscardStringContext c.router._dnsToolsConfig.text
    )).settings.recursionNetworkACL;
  effectiveOf =
    c:
    builtins.fromJSON (
      builtins.unsafeDiscardStringContext c.environment.etc."router/effective.json".text
    );
  homeNetsOf = c: c.router._internal.allHomeNets;
  tailnet = [
    "100.64.0.0/10"
    "fd7a:115c:a1e0::/48"
  ];

  checks = [
    {
      name = "evaluates";
      ok = failedAssertions sys == [ ] && failedAssertions exitNode == [ ];
      detail = "assertions failed: ${
        lib.concatStringsSep " | " (failedAssertions sys ++ failedAssertions exitNode)
      }";
    }

    # ── Firewall ──
    {
      name = "wan-port-open";
      ok = has sys ''iifname "${wan}" udp dport 41641 accept comment "Allow Tailscale"'';
      detail = "UDP 41641 is not accepted on the WAN";
    }
    {
      name = "daemon-uses-that-port";
      ok = lib.elem "PORT=41641" sys.systemd.services.tailscaled.serviceConfig.Environment;
      detail = "tailscaled: ${builtins.toJSON sys.systemd.services.tailscaled.serviceConfig.Environment}";
    }
    {
      name = "lan-both-ways";
      ok =
        has sys ''iifname "br-lan" oifname "tailscale0" accept''
        && has sys ''iifname "tailscale0" oifname "br-lan" accept'';
      detail = "no forward rules between the LAN and tailscale0";
    }
    {
      name = "tailnet-trusted-like-wireguard";
      ok =
        lib.elem "tailscale0" sys.router._internal.trustedIFs
        && has exitNode ''iifname { "br-lan", "wg0", "tailscale0" } accept'';
      detail = "tailscale0 is not accepted with the trusted interfaces";
    }
    {
      name = "exit-node-rules-only-when-on";
      ok =
        has exitNode ''iifname "tailscale0" oifname "${wan}" accept''
        && has exitNode ''iifname "${wan}" oifname "tailscale0" ct state { established, related } accept''
        && !(has sys ''iifname "tailscale0" oifname "${wan}"'')
        && !(has sys ''iifname "${wan}" oifname "tailscale0"'');
      detail = "forwarding between tailscale0 and the WAN does not follow advertiseExitNode";
    }
    {
      # The WAN masquerade is IPv4 only, and tailnet IPv6 is not routable.
      name = "exit-node-ipv6-masquerade-only-when-on";
      ok =
        has exitNode ''ip6 saddr fd7a:115c:a1e0::/48 oifname "${wan}" masquerade''
        && !(has sys "ip6 saddr fd7a:115c:a1e0::/48");
      detail = "the tailnet's IPv6 masquerade does not follow advertiseExitNode";
    }
    {
      name = "ip-forwarding";
      ok =
        sys.boot.kernel.sysctl."net.ipv4.conf.all.forwarding" == true
        && sys.boot.kernel.sysctl."net.ipv6.conf.all.forwarding" == true;
      detail = "IPv4 or IPv6 forwarding is off";
    }

    # ── Internal networks ──
    {
      name = "home-nets";
      ok =
        homeNetsOf sys == homeNetsOf off
        ++ tailnet
        ++ [
          "192.168.50.0/24"
          "fd00:50::/64"
        ];
      detail = "want the tailnet and each advertised route once, got ${builtins.toJSON (homeNetsOf sys)}";
    }
    {
      name = "resolver-answers-tailnet";
      ok = lib.all (n: lib.elem n (dnsAcl sys)) tailnet;
      detail = "recursionNetworkACL = ${builtins.toJSON (dnsAcl sys)}";
    }

    # ── Units ──
    {
      # nixpkgs' own login unit puts the key on a command line.
      name = "nixpkgs-login-unit-unused";
      ok =
        sys.services.tailscale.authKeyFile == null
        && !(sys.systemd.services ? tailscaled-autoconnect)
        && !(sys.systemd.services ? tailscaled-set);
      detail = "tailscaled-autoconnect or tailscaled-set is configured beside router-tailscale";
    }
    {
      # A oneshot would hold up every rebuild until the control server answers.
      name = "login-does-not-block-a-rebuild";
      ok = sys.systemd.services.router-tailscale.serviceConfig.Type == "exec";
      detail = "Type = ${sys.systemd.services.router-tailscale.serviceConfig.Type}";
    }
    {
      name = "cockpit-sees-effective-settings";
      ok = (effectiveOf sys).tailscale == example && !(effectiveOf off).tailscale.enable;
      detail = "effective.json does not carry the tailscale section";
    }
    {
      name = "off-changes-nothing";
      ok =
        !(lib.hasInfix "tailscale" (rulesetOf off))
        && !(lib.hasInfix "41641" (rulesetOf off))
        && !off.services.tailscale.enable
        && !(off.systemd.services ? router-tailscale)
        && !(lib.any (n: lib.elem n (homeNetsOf off)) tailnet);
      detail = "Tailscale leaves traces in a router that does not use it";
    }
    {
      name = "system-toplevel-instantiates";
      ok = builtins.isString sys.system.build.toplevel.drvPath;
      detail = "the system closure does not instantiate";
    }

    # ── Validation ──
    {
      name = "needs-auth-key-file";
      ok = lib.any (lib.hasInfix "enabled without router.tailscale.authKeyFile") (failedAssertions noKey);
      detail = "got: ${lib.concatStringsSep " | " (failedAssertions noKey)}";
    }
    {
      name = "pasted-key-not-echoed";
      ok = !(lib.any (lib.hasInfix "tskey-auth") badMessages);
      detail = "an assertion message prints the auth key";
    }
    (rejects "auth-key-is-a-path" "router.tailscale.authKeyFile must be the absolute path")
    (rejects "login-server-url" "loginServer: 'headscale.example.com' is not an http:// or https:// URL")
    (rejects "node-name" "hostname: 'my router' is not a host name")
    (rejects "tags" "tags: 'infra', 'tag:1st' — a tag is written tag:name")
    (rejects "default-routes" "advertiseRoutes: '0.0.0.0/0', '::/0' is a default route")
    (rejects "route-syntax" "advertiseRoutes: 'lan', '192.168.50.1' — a route is")
    (rejects "route-host-bits" "advertiseRoutes: '192.168.50.5/24', 'fd00:50::1/64' names a host")
    (rejects "wireguard-interface-name" "a tunnel cannot be named 'tailscale0'")
    (rejects "wireguard-port" "'wg1' listens on UDP 41641")
  ];

  failures = lib.filter (c: !c.ok) checks;

  # ── The login script, against a fake tailscale ──
  # $FAKE/state is the daemon's BackendState and $FAKE/nodekey its node key; `up`
  # logs its arguments and then does what $FAKE/on-up says.
  fakeTailscale = pkgs.writeShellScriptBin "tailscale" ''
    case "$1" in
      status)
        printf '{"BackendState":"%s","Self":{"PublicKey":"%s","Tags":["tag:infra","tag:subnet-router"]}}\n' \
          "$(cat "$FAKE/state")" "$(cat "$FAKE/nodekey")"
        ;;
      up)
        printf '%s\n' "$@" > "$FAKE/args"
        . "$FAKE/on-up"
        ;;
    esac
  '';
  loginScript =
    (evalWith {
      services.tailscale.package = fakeTailscale;
      router.tailscale = example // {
        authKeyFile = "/build/authkey";
      };
    }).systemd.services.router-tailscale.serviceConfig.ExecStart;
in
pkgs.runCommand "router-tailscale-eval" { } ''
  # Built for their checkPhase: `nft --check` over the generated rulesets.
  : ${toString rulesScripts}

  failed=
  fail() {
    [ -n "$failed" ] || echo "Tailscale generation regressed:" >&2
    failed=1
    echo "  FAIL $1" >&2
    echo "       $2" >&2
  }
  ${lib.concatMapStringsSep "\n" (
    f: "fail ${lib.escapeShellArg f.name} ${lib.escapeShellArg f.detail}"
  ) failures}

  export FAKE=$PWD/fake STATE_DIRECTORY=$PWD/state
  key_file=/build/authkey
  mkdir -p "$FAKE" "$STATE_DIRECTORY"
  echo nodekey:old > "$FAKE/nodekey"

  # login NAME STATE ON-UP: one run with the daemon in STATE. A run that does
  # not end in a login retries, so it is cut off after its first attempt.
  login() {
    name=$1
    echo "$2" > "$FAKE/state"
    echo "$3" > "$FAKE/on-up"
    : > "$FAKE/args"
    rc=0
    timeout 8 ${loginScript} > log 2>&1 || rc=$?
  }
  args() { tr '\n' ' ' < "$FAKE/args"; }
  has_arg() { grep -qxF -e "$1" "$FAKE/args" || fail "$name" "no $1 in: $(args)"; }
  no_arg() { ! grep -q -e "$1" "$FAKE/args" || fail "$name" "unwanted $1 in: $(args)"; }
  ends() { [ "$rc" = "$1" ] || fail "$name" "exit $rc, want $1: $(cat log)"; }
  succeeds='echo Running > "$FAKE/state"'

  echo SECRETKEY > "$key_file"

  login first-login NeedsLogin "$succeeds"
  ends 0
  has_arg "--auth-key=file:$key_file"
  no_arg --force-reauth
  no_arg SECRETKEY
  for flag in --reset --login-server=https://headscale.example.com --hostname=router \
    --advertise-tags=tag:subnet-router,tag:infra \
    --advertise-routes=10.48.4.0/24,192.168.50.0/24,fd00:50::/64 \
    --advertise-exit-node=false --accept-routes=true --accept-dns=false --netfilter-mode=off; do
    has_arg "$flag"
  done

  # Logged in, as after every reboot and rebuild: the key is not needed.
  mv "$key_file" "$key_file.away"
  login settings-only Running "$succeeds"
  ends 0
  has_arg --reset
  no_arg --auth-key

  # Logged out with no key: says so, without a pointless `up`.
  login missing-key NeedsLogin "$succeeds"
  ends 124
  [ ! -s "$FAKE/args" ] || fail "$name" "ran up without a key: $(args)"
  grep -qF "there is no auth key in $key_file" log || fail "$name" "log: $(cat log)"
  mv "$key_file.away" "$key_file"

  # A changed login server or tag takes a new login.
  echo "https://old.example.com tag:infra" > "$STATE_DIRECTORY/identity"
  login changed-identity Running "$succeeds"
  ends 0
  has_arg "--auth-key=file:$key_file"
  has_arg --force-reauth
  login changed-identity-once Running "$succeeds"
  no_arg --auth-key

  # Refused by the control server: reported, retried, not taken for a login.
  rm "$STATE_DIRECTORY/identity"
  login refused-key NeedsLogin 'echo "backend error: invalid key"; exit 1'
  ends 124
  grep -qF "Not connected: backend error: invalid key" log || fail "$name" "log: $(cat log)"
  [ ! -e "$STATE_DIRECTORY/identity" ] || fail "$name" "recorded a login that failed"

  # Logged in, but `up` gave up waiting for the connection or for an admin's
  # approval: a second attempt must not spend a single-use key again.
  for state in Starting NeedsMachineAuth; do
    rm -f "$STATE_DIRECTORY/identity"
    login "slow-$state" NeedsLogin "echo $state > \"\$FAKE/state\"; echo timeout; exit 1"
    ends 124
    login "slow-$state-retry" "$state" "$succeeds"
    ends 0
    no_arg --auth-key
  done

  # A re-login that times out while the node still shows its old session: the
  # control server may have taken the key, so it is not used a second time.
  stale() { echo "https://old.example.com tag:infra" > "$STATE_DIRECTORY/identity"; }
  no_up() { [ ! -s "$FAKE/args" ] || fail "$name" "ran up: $(args)"; }
  stale
  login slow-reauth Running 'echo timeout; exit 1'
  has_arg --force-reauth
  login slow-reauth-retry Running "$succeeds"
  ends 124
  no_up
  grep -qF "not confirmed" log || fail "$name" "log: $(cat log)"

  # Nor once the node shows as logged out.
  login slow-reauth-logged-out NeedsLogin "$succeeds"
  ends 124
  no_up
  grep -qF "not confirmed" log || fail "$name" "log: $(cat log)"

  # A new node key shows that it did go through.
  echo nodekey:new > "$FAKE/nodekey"
  login slow-reauth-confirmed Running "$succeeds"
  ends 0
  no_arg --auth-key

  # Without that, a new auth key is used.
  stale
  login slow-reauth-again Running 'echo timeout; exit 1'
  echo NEWKEY > "$key_file"
  login new-key Running "$succeeds"
  ends 0
  has_arg --force-reauth

  # A re-login that left the node logged out did not go through.
  stale
  login failed-reauth Running 'echo NeedsLogin > "$FAKE/state"; echo timeout; exit 1'
  login failed-reauth-retry NeedsLogin "$succeeds"
  ends 0
  has_arg "--auth-key=file:$key_file"

  # No state to go by, as when tailscaled stops answering: the re-login is still
  # open, so the key is not used again.
  for state in "" NoState; do
    rm -f "$STATE_DIRECTORY/pending"
    stale
    login "unknown-reauth-$state" Running "echo $state > \"\$FAKE/state\"; echo timeout; exit 1"
    login "unknown-reauth-$state-retry" Running "$succeeds"
    ends 124
    no_up
  done
  rm "$STATE_DIRECTORY/pending"

  # A re-login forced on a node that is not running is confirmed too: where the
  # status shows no node key, the one from the last login is compared.
  login last-login Running "$succeeds"
  stale
  echo nodekey:0000 > "$FAKE/nodekey"
  login starting-reauth Starting 'echo timeout; exit 1'
  has_arg --force-reauth
  echo nodekey:newer > "$FAKE/nodekey"
  login starting-reauth-confirmed Running "$succeeds"
  ends 0
  no_arg --auth-key

  # Waiting for approval with the node key from before says nothing about the
  # re-login: it is not recorded.
  stale
  login approval-reauth NeedsMachineAuth 'echo timeout; exit 1'
  has_arg --force-reauth
  login approval-reauth-retry NeedsMachineAuth "$succeeds"
  ends 124
  no_up

  # With a new node key it is.
  echo OTHERKEY > "$key_file"
  login approval-reauth-new Running \
    'echo nodekey:approved > "$FAKE/nodekey"; echo NeedsMachineAuth > "$FAKE/state"; echo timeout; exit 1'
  [ ! -e "$STATE_DIRECTORY/pending" ] || fail "$name" "the new login is not recorded"

  # Back to the login on record while a re-login to another server is open:
  # tailscaled may hold that server already, and then refuses the change back
  # unless the login is forced. The open re-login is a real one, with its mark
  # and the record changed to what they are after the settings went back.
  stale
  login open-reauth Running 'echo timeout; exit 1'
  head -n 1 "$STATE_DIRECTORY/pending" > identity
  sed -i '1s|.*|https://old.example.com tag:infra|' "$STATE_DIRECTORY/pending"
  refuses='grep -qxF -e --force-reauth "$FAKE/args" ||
    { echo "changing --login-server needs --force-reauth"; exit 1; }'

  # With no login on record and no key, no `up` that can only be refused.
  rm "$STATE_DIRECTORY/identity"
  mv "$key_file" "$key_file.away"
  login reverted-no-key Running "$refuses"
  ends 124
  no_up
  grep -qF "there is no auth key in $key_file" log || fail "$name" "log: $(cat log)"
  mv "$key_file.away" "$key_file"
  cp identity "$STATE_DIRECTORY/identity"

  login reverted Running "$refuses; echo timeout; exit 1"
  has_arg "--auth-key=file:$key_file"
  has_arg --force-reauth

  # That re-login is open in turn, although it is for the login on record.
  login reverted-retry Running "$refuses"
  ends 124
  no_up
  grep -qF "not confirmed" log || fail "$name" "log: $(cat log)"

  echo REVERTKEY > "$key_file"
  login reverted-new-key Running "$refuses"
  ends 0
  has_arg --force-reauth
  [ ! -e "$STATE_DIRECTORY/pending" ] || fail "$name" "the new login is not recorded"

  # Connected already, with no login on record and no key: the settings are
  # applied to the login there is.
  rm "$STATE_DIRECTORY/identity" "$key_file"
  login no-record-no-key Running "$succeeds"
  ends 0
  has_arg --reset
  no_arg --auth-key
  [ -e "$STATE_DIRECTORY/identity" ] || fail "$name" "no login recorded"

  [ -z "$failed" ] || exit 1
  touch $out
''
