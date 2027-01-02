# ── Tailscale module ──────────────────────────────────────────────────────────
# The router as a node of a Tailscale or Headscale tailnet (`router.tailscale`):
# subnet router for the LAN, and optionally an exit node. A sibling of
# router.wireguard; the two run side by side.
#
# tailscaled comes from nixpkgs. Three things are done here instead of by it:
#
#   • Login — router-tailscale.service, not nixpkgs' tailscaled-autoconnect,
#     which reads the auth key onto the `tailscale up` command line and only
#     ever acts on a node that is logged out, so a changed login server or tag
#     would silently never apply. See loginScript.
#   • Firewall — `--netfilter-mode=off`: modules/firewall.nix is the only owner
#     of the ruleset, and carries the tailnet's rules next to WireGuard's.
#     tailscaled's own would also accept traffic ahead of ours. Without them it
#     translates no addresses either: LAN devices see each tailnet device's own.
#   • DNS — `--accept-dns=false`: the router resolves through its own resolver
#     and must not have resolv.conf pointed at the tailnet's.
#
# The auth key never enters the settings or the Nix store: authKeyFile is a
# path, and tailscale reads the file itself (`--auth-key=file:<path>`).
{
  config,
  lib,
  pkgs,
  ...
}:
with lib;
let
  cfg = config.router;
  tcfg = cfg.tailscale;
  netLib = import ./lib/net.nix { inherit lib; };
  inherit (config.router._internal) tsIF tsPort wgNames;

  # ── Validation ──────────────────────────────────────────
  # The same rules as pkgs/cockpit-router/src/tailscale.ts, which applies them
  # to the form. tailscale itself would only refuse a bad value at runtime,
  # after the switch.
  isLoginServer =
    s:
    builtins.match "https?://([A-Za-z0-9.-]+|\\[[0-9A-Fa-f:]+])(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?" s
    != null;
  isNodeName = s: builtins.match "[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?" s != null;
  isTag = s: builtins.match "tag:[A-Za-z][A-Za-z0-9-]*" s != null;
  isDefaultRoute = hasSuffix "/0";
  isRoute = s: netLib.isPrefix s && hasInfix "/" s;

  badTags = filter (x: !(isTag x)) tcfg.tags;
  defaultRoutes = filter isDefaultRoute tcfg.advertiseRoutes;
  badRoutes = filter (r: !(isDefaultRoute r) && !(isRoute r)) tcfg.advertiseRoutes;
  hostRoutes = filter (r: isRoute r && netLib.hasHostBits r) tcfg.advertiseRoutes;
  quoted = concatMapStringsSep ", " (s: "'${s}'");

  # ── Login ───────────────────────────────────────────────
  loginServer =
    if tcfg.loginServer != null then tcfg.loginServer else "https://controlplane.tailscale.com";

  # Every setting on every run: --reset returns whatever is not listed to its
  # default, so what the node does is what the settings say, not what somebody
  # once typed on it.
  upFlags = [
    "--reset"
    "--login-server=${loginServer}"
    "--advertise-tags=${concatStringsSep "," tcfg.tags}"
    "--advertise-routes=${concatStringsSep "," tcfg.advertiseRoutes}"
    "--advertise-exit-node=${boolToString tcfg.advertiseExitNode}"
    "--accept-routes=${boolToString tcfg.acceptRoutes}"
    "--accept-dns=false"
    "--netfilter-mode=off"
    "--timeout=60s"
  ]
  ++ optional (tcfg.hostname != null) "--hostname=${tcfg.hostname}";

  # What the control server fixes when a node logs in. Everything else can
  # change while it stays logged in.
  identity = concatStringsSep " " ([ loginServer ] ++ sort lessThan (unique tcfg.tags));

  # loginScript:
  #   Applies the settings, and logs the node in only when it has to: when it
  #   is logged out, or when the login server or the tags are not the ones it
  #   last logged in with. Any other run leaves the auth key alone, so a
  #   single-use or expired key does no harm once the node is in.
  #
  #   A re-login after such a change can go through although `up` fails, while
  #   the node still looks as it did. Until the status shows the new login, the
  #   key that was tried is not used a second time.
  #
  #   It retries for as long as it takes instead of failing. A control server
  #   that is down, or a key that has expired, must not fail the rebuild (a
  #   failed unit does); the reason goes to the journal and to the unit's
  #   status line, which Cockpit shows. That line only ever holds the reason a
  #   login is waiting or failing; a successful login clears it.
  loginScript = pkgs.writeShellApplication {
    name = "router-tailscale-login";
    runtimeInputs = [
      config.services.tailscale.package
      pkgs.coreutils
      pkgs.jq
      config.systemd.package
    ];
    text = ''
      identity=${escapeShellArg identity}
      key_file=${escapeShellArg (toString tcfg.authKeyFile)}
      # The identity of the last login that went through.
      recorded=$STATE_DIRECTORY/identity
      # A re-login not known to have gone through: the identity it was for, the
      # hash of the key it used and the node key from before it.
      pending=$STATE_DIRECTORY/pending
      # The node key of the last login that went through.
      recorded_key=$STATE_DIRECTORY/node-key

      report() {
        echo "$1"
        systemd-notify --status="$1" || true
      }

      # tailscaled's state, empty while it does not answer.
      backend_state() {
        tailscale status --json --peers=false 2>/dev/null | jq -r '.BackendState // ""' || true
      }

      # Just started, tailscaled has not read its own state yet. Without its
      # control server it stays that way, which `tailscale up` can work with.
      settled_state() {
        local state=""
        for _ in $(seq 20); do
          state=$(backend_state)
          case "$state" in
            "" | NoState) sleep 1 ;;
            *) break ;;
          esac
        done
        echo "$state"
      }

      record() {
        echo "$identity" >"$recorded"
        node_key >"$recorded_key"
        rm -f "$pending"
      }

      # The node key in the status, empty when it shows none (or all zeros).
      node_key() {
        tailscale status --json --peers=false 2>/dev/null |
          jq -r '.Self.PublicKey // "" | if test("^nodekey:0*$") then "" else . end' || true
      }

      # Whether the status shows a re-login in effect. A login draws a new node
      # key, so the session from before it still has the old one ($1).
      relogged() {
        tailscale status --json --peers=false 2>/dev/null |
          jq -e --arg old "$1" --argjson tags ${escapeShellArg (builtins.toJSON tcfg.tags)} '
            (.BackendState == "Running" or .BackendState == "NeedsMachineAuth")
            and $old != "" and (.Self.PublicKey // "" | test("^(nodekey:0*)?$") | not)
            and .Self.PublicKey != $old
            and $tags - (.Self.Tags // []) == []' >/dev/null
      }

      attempt() {
        local before after out hash old="" force="" mark=() login=()
        before=$(settled_state)
        [ ! -e "$pending" ] || mapfile -t mark <"$pending"
        if [ "''${mark[0]:-}" = "$identity" ] && relogged "''${mark[2]:-}"; then
          record
          mark=()
        fi

        if [ "$before" = NeedsLogin ]; then
          login=("--auth-key=file:$key_file")
        elif [ "$(cat "$recorded" 2>/dev/null)" != "$identity" ]; then
          # A running node with no login on record and no key for a new one gets
          # its settings applied to the login it has. `up` refuses what would
          # take a new login. Not after a re-login that is still open: tailscaled
          # then holds the new settings over the old session.
          if [ "$before" != Running ] || [ -e "$recorded" ] || [ -s "$key_file" ] ||
            [ "''${mark[0]:-}" = "$identity" ]; then
            login=("--auth-key=file:$key_file" --force-reauth)
            force=1
          fi
        fi
        if [ "''${#login[@]}" -gt 0 ] && [ ! -s "$key_file" ]; then
          report "Login needed, but there is no auth key in $key_file"
          return 1
        fi

        # The key of an open re-login may be spent, also once the node shows as
        # logged out.
        if [ "''${#login[@]}" -gt 0 ]; then
          hash=$(sha256sum <"$key_file")
          if [ "''${mark[0]:-}" = "$identity" ] && [ "''${mark[1]:-}" = "$hash" ]; then
            report "New login on ${loginServer} not confirmed; this auth key is not used again. If this stays, save a new key"
            return 1
          fi
        fi

        # Marked before `up`, so that a restart in the middle of it counts too.
        if [ -n "$force" ]; then
          # `up` cannot send the key to a silent tailscaled, so do not mark it.
          if [ -z "$before" ]; then
            report "Not connected: tailscaled does not answer"
            return 1
          fi
          # Not every state shows a node key. The mark for this identity, or
          # else the last login, has it then. The last login's is not used after
          # an open re-login for another identity, which may have replaced it.
          old=$(node_key)
          if [ -z "$old" ] && [ "''${mark[0]:-}" = "$identity" ]; then
            old=''${mark[2]:-}
          elif [ -z "$old" ] && [ "''${#mark[@]}" -eq 0 ]; then
            old=$(cat "$recorded_key" 2>/dev/null)
          fi
          printf '%s\n' "$identity" "$hash" "$old" >"$pending"
        fi

        if out=$(tailscale up ${escapeShellArgs upFlags} "''${login[@]}" 2>&1); then
          [ -z "$out" ] || echo "$out"
          record
          # systemd keeps the status after this script exits, and Cockpit would
          # show it as the reason once the login expires.
          echo "Logged in to ${loginServer}"
          systemd-notify --status="" || true
          return 0
        fi
        [ -z "$out" ] || echo "$out"

        # The login can have gone through although `up` gave up waiting for the
        # connection. Record it, or the next attempt would spend the key again.
        after=$(backend_state)
        if [ "$after" = NeedsMachineAuth ]; then
          # After a forced re-login this can still be the session from before.
          if [ -z "$force" ] || relogged "$old"; then
            record
          fi
          report "Waiting for this device to be approved on ${loginServer}"
          return 1
        fi
        if [ "$before" = NeedsLogin ]; then
          case "$after" in
            Starting | Running) record ;;
          esac
        elif [ -n "$force" ] && [ "$after" = NeedsLogin ]; then
          # Logged out: the re-login did not go through. Any other state, or
          # none, leaves that open and the mark stays.
          rm -f "$pending"
        fi
        report "Not connected: $(tail -n 1 <<<"$out")"
        return 1
      }

      delay=15
      until attempt; do
        sleep "$delay"
        delay=$((delay * 2 > 300 ? 300 : delay * 2))
      done
    '';
  };
in
{
  options.router.tailscale = {
    enable = mkEnableOption "the router as a node of a Tailscale or Headscale network (tailnet)";

    loginServer = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "https://headscale.example.com";
      description = "URL of the control server, for a self-hosted Headscale. Null uses Tailscale's own service.";
    };

    authKeyFile = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "/etc/router/secrets/tailscale-auth.key";
      description = ''
        Path to a root-owned file holding a pre-authentication key from the
        control server. The router reads it only to log in: the first time,
        after it is found logged out (for example after its login expired or it
        was removed from the tailnet, at the next boot or Log in again), and when
        loginServer or tags change. The file holds the bare key — never put the
        key itself here.
      '';
    };

    hostname = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "router";
      description = "The router's name in the tailnet. Null uses its host name.";
    };

    tags = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "tag:subnet-router" ];
      description = "Tags the router asks for when it logs in, each written tag:name. The control server's policy must allow them.";
    };

    advertiseRoutes = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [ "192.168.50.0/24" ];
      description = "Subnets the router offers to the tailnet, usually the LAN. Each one has to be approved on the control server.";
    };

    advertiseExitNode = mkOption {
      type = types.bool;
      default = false;
      description = "Offer the router as an exit node: tailnet devices can send all their internet traffic through its WAN. Has to be approved on the control server.";
    };

    acceptRoutes = mkOption {
      type = types.bool;
      default = false;
      description = "Use the subnets other tailnet nodes advertise. An accepted subnet that overlaps one of the router's own networks takes that network's traffic.";
    };
  };

  config = mkIf tcfg.enable {
    assertions = [
      {
        assertion = tcfg.authKeyFile != null;
        message = "router.tailscale: enabled without router.tailscale.authKeyFile — set the path of a file holding a pre-authentication key";
      }
      {
        # The value is left out of the message: it may be a key.
        assertion = tcfg.authKeyFile == null || hasPrefix "/" tcfg.authKeyFile;
        message = "router.tailscale.authKeyFile must be the absolute path of a file holding the key, never the key itself";
      }
      {
        assertion = tcfg.loginServer == null || isLoginServer tcfg.loginServer;
        message = "router.tailscale.loginServer: '${toString tcfg.loginServer}' is not an http:// or https:// URL, such as https://headscale.example.com — set it to null for Tailscale's own service";
      }
      {
        assertion = tcfg.hostname == null || isNodeName tcfg.hostname;
        message = "router.tailscale.hostname: '${toString tcfg.hostname}' is not a host name — use 1-63 letters, digits and inner hyphens";
      }
      {
        assertion = badTags == [ ];
        message = "router.tailscale.tags: ${quoted badTags} — a tag is written tag:name, the name starting with a letter and holding only letters, digits and hyphens";
      }
      {
        assertion = defaultRoutes == [ ];
        message = "router.tailscale.advertiseRoutes: ${quoted defaultRoutes} is a default route — set router.tailscale.advertiseExitNode instead";
      }
      {
        assertion = badRoutes == [ ];
        message = "router.tailscale.advertiseRoutes: ${quoted badRoutes} — a route is an IPv4 or IPv6 subnet with its prefix length, such as 192.168.50.0/24";
      }
      {
        assertion = hostRoutes == [ ];
        message = "router.tailscale.advertiseRoutes: ${quoted hostRoutes} names a host, not a subnet — clear the bits after the prefix length, as in 192.168.50.0/24";
      }
      {
        assertion = !(elem tsIF wgNames);
        message = "router.wireguard: a tunnel cannot be named '${tsIF}' while router.tailscale is enabled — Tailscale's interface has that name";
      }
      {
        assertion = !(any (n: cfg.wireguard.${n}.listenPort == tsPort) wgNames);
        message = "router.wireguard: ${
          quoted (filter (n: cfg.wireguard.${n}.listenPort == tsPort) wgNames)
        } listens on UDP ${toString tsPort}, which router.tailscale uses — give the tunnel another listenPort";
      }
    ];

    services.tailscale = {
      enable = true;
      port = tsPort;
      interfaceName = tsIF;
      # Turns on IPv4 and IPv6 forwarding for every interface. networkd sets it
      # per interface elsewhere, but nixpkgs keeps networkd off this one.
      useRoutingFeatures = "server";
    };

    systemd.services.router-tailscale = {
      description = "Log the router in to its tailnet and apply its Tailscale settings";
      after = [ "tailscaled.service" ];
      wants = [ "tailscaled.service" ];
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        # Started as soon as it runs, so neither boot nor a rebuild waits for
        # the control server.
        Type = "exec";
        RemainAfterExit = true;
        NotifyAccess = "all"; # systemd-notify, for the status line
        ExecStart = getExe loginScript;
        Restart = "on-failure";
        RestartSec = "30s";
        StateDirectory = "router-tailscale";
        StateDirectoryMode = "0700";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
      };
    };
  };
}
