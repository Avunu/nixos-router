# ── System module ─────────────────────────────────────────────────────────────
# The host platform layer: image slimming, boot/disko, kernel/sysctl tuning,
# system identity, the Cockpit web UI (which installs the in-repo router plugin),
# packages, journald limits, SSH/sudo hardening, the admin user, Nix GC /
# auto-upgrade, and the /etc/router/effective.json snapshot the Cockpit UI reads.
{
  config,
  lib,
  pkgs,
  ...
}:
with lib;
let
  cfg = config.router;
  netLib = import ./lib/net.nix { inherit lib; };

  # ── Derived values ──────────────────────────────────────
  # Network topology (interface names, CIDRs, the VLAN/port model, and
  # the networkd-unit helpers) is computed once in modules/topology.nix
  # and exposed via `config.router._internal`. Re-bind the names here so
  # the config implementation below keeps reading them unqualified.
  t = config.router._internal;
  inherit (t)
    brLAN
    lanGW
    lanPrefix
    lanCIDR
    wgNames
    wgInterfaces
    wgIFNames
    lanNets
    wgNets
    guestNets
    allHomeNets
    homeNets
    nftSet
    trustedIFs
    ;

  # cockpitRouterPlugin:
  #   The in-repo Cockpit plugin (pkgs/cockpit-router) that adds
  #   router-specific views (hosts & groups, access policies, users,
  #   reports, Suricata, diagnostics) to Cockpit. Installed via the
  #   services.cockpit.plugins hook. Local service ports/token paths
  #   are written into config.js so the frontend can reach Technitium
  #   and router-logd on localhost — by `withConfig`, a per-router
  #   wrapper around the shared (binary-cached) npm bundle.
  cockpitRouterPlugin = (pkgs.callPackage ../pkgs/cockpit-router/package.nix { }).withConfig {
    technitiumPort = cfg.dns.technitium.webPort;
    logdPort = cfg.reporting.logd.port;
    hostName = cfg.hostName;
    flakePath = cfg.cockpit.flakePath;
    settingsFile = cfg.cockpit.settingsFile;
  };

  # The lock file this router last switched to, as `sha256sum` prints it (so with
  # its path). `update` compares against this, not against the lock it found: a
  # failed update leaves the lock moved, and would never be tried again.
  appliedLock = "/var/lib/router-rebuild/applied-lock";

  # router-rebuild: every rebuild the admin asks for (see its systemPackages
  # entry). The environment is nixos-upgrade.service's, since a unit inherits
  # nothing from whoever started it.
  rebuildEnv = config.nix.envVars // config.networking.proxy.envVars // { HOME = "/root"; };
  routerRebuild = pkgs.writeShellApplication {
    name = "router-rebuild";
    # The single-quoted `$name`s are jq's variables, not the shell's.
    excludeShellChecks = [ "SC2016" ];
    runtimeInputs = with pkgs; [
      config.nix.package
      config.system.build.nixos-rebuild
      coreutils
      gitMinimal
      jq
      openssh
      systemd
    ];
    text = ''
      ${concatStringsSep "\n" (
        mapAttrsToList (k: v: "export ${k}=${escapeShellArg (toString v)}") rebuildEnv
      )}

      UNIT=router-rebuild.service
      STATUS_DIR=/run/cockpit-router
      STATUS=$STATUS_DIR/rebuild.json
      BUILDING=$STATUS_DIR/building-lock
      APPLIED=${appliedLock}
      SELF=$(readlink -f "$0")

      usage() {
        cat >&2 <<'EOF'
      usage: router-rebuild [--no-block] apply|check|update [FLAKE [HOST]]
             router-rebuild [--no-block] rollback

        apply     build the saved settings and switch to them
        check     build them without switching (nixos-rebuild dry-build)
        update    update the flake inputs, then rebuild if any changed
        rollback  switch back to the previous generation

      Every run happens in router-rebuild.service, one at a time, and the web
      UI follows it. The output streams here; interrupting only stops that,
      not the rebuild. --no-block starts the run and returns at once.
      EOF
        exit 2
      }

      # The run's record for the web UI, which watches this file. Readable by
      # everyone, like the unit's state on D-Bus: it holds no secrets.
      status_write() {
        install -d -m 0755 "$STATUS_DIR"
        tmp=$(mktemp "$STATUS.XXXXXX")
        jq "$@" >"$tmp"
        chmod 0644 "$tmp"
        mv -f "$tmp" "$STATUS"
      }

      lock_hash() {
        sha256sum "$FLAKE/flake.lock" 2>/dev/null || true
      }

      # ExecStopPost: how the run ended, including when it was cancelled or
      # never got as far as writing its start.
      finish() {
        if [ "''${SERVICE_RESULT:-}" = success ] && [ -s "$BUILDING" ]; then
          install -D -m 0644 "$BUILDING" "$APPLIED"
        fi
        rm -f "$BUILDING"
        base='{}'
        if [ -f "$STATUS" ] &&
          [ "$(jq -r '.invocation // empty' "$STATUS" 2>/dev/null || true)" = "''${INVOCATION_ID:-}" ]; then
          base=$(cat "$STATUS")
        fi
        status_write -n \
          --argjson base "$base" \
          --arg op "''${ROUTER_OP:-}" \
          --arg inv "''${INVOCATION_ID:-}" \
          --argjson at "$(date +%s)" \
          --arg result "''${SERVICE_RESULT:-}" \
          --arg code "''${EXIT_CODE:-}" \
          --arg status "''${EXIT_STATUS:-}" \
          --arg after "$(readlink -f /run/current-system)" \
          '{op: $op, invocation: $inv} + $base
            + {finishedAt: $at, result: $result, exitCode: $code, exitStatus: $status, systemAfter: $after}'
      }

      describe() {
        case $1 in
          apply) echo "Apply router settings" ;;
          check) echo "Check router configuration" ;;
          update) echo "Update router system" ;;
          rollback) echo "Roll back router system" ;;
        esac
      }

      # Something else already rebuilding: this unit, the nightly upgrade (and
      # the flake update it runs first), or an activation from anywhere.
      busy() {
        for unit in "$UNIT" nixos-upgrade.service flake-update.service \
          nixos-rebuild-switch-to-configuration.service; do
          case $(systemctl show -P ActiveState "$unit") in
            activating | active | deactivating | reloading)
              echo "$unit"
              return 0
              ;;
          esac
        done
        return 1
      }

      argv=("$@")
      block=1
      if [ "''${1:-}" = --no-block ]; then
        block=0
        shift
      fi
      op=''${1:-}
      case $op in
        apply | check | update | rollback | finish) shift ;;
        *) usage ;;
      esac
      FLAKE=''${1:-${cfg.cockpit.flakePath}}
      HOST=''${2:-${cfg.hostName}}

      # One password prompt for the whole run. By absolute path: the setuid
      # wrapper is the only sudo that works, and it is not on the PATH set
      # above. Cockpit and the unit already run this as root.
      if [ "$(id -u)" -ne 0 ]; then
        exec /run/wrappers/bin/sudo "$0" "''${argv[@]}"
      fi

      if [ "$op" = finish ]; then
        finish
        exit 0
      fi

      # ── Inside the unit: do the work ──────────────────────────────────
      if [ "''${ROUTER_REBUILD_UNIT:-}" = 1 ]; then
        status_write -n \
          --arg op "$op" \
          --arg inv "''${INVOCATION_ID:-}" \
          --argjson at "$(date +%s)" \
          --arg before "$(readlink -f /run/current-system)" \
          '{op: $op, invocation: $inv, startedAt: $at, systemBefore: $before}'
        # exec: nixos-rebuild is the unit's main process, so a cancel's
        # SIGTERM reaches it rather than this shell.
        case $op in
          apply)
            lock_hash >"$BUILDING"
            exec nixos-rebuild switch --flake "$FLAKE#$HOST" --impure
            ;;
          check)
            exec nixos-rebuild dry-build --flake "$FLAKE#$HOST" --impure
            ;;
          rollback)
            exec nixos-rebuild switch --rollback
            ;;
          update)
            # With nothing to switch to, a rebuild is minutes of eval for a
            # generation identical to the running one. Only inputs count here —
            # saved settings are applied by `router-rebuild apply` (Cockpit's
            # Apply).
            echo ":: Updating flake inputs in $FLAKE"
            nix flake update --flake "$FLAKE"
            lock=$(lock_hash)
            if [ -n "$lock" ] && [ "$lock" = "$(cat "$APPLIED" 2>/dev/null || true)" ]; then
              echo ":: Flake lock unchanged, skipping rebuild"
              status_write '. + {note: "unchanged"}' "$STATUS"
              exit 0
            fi
            printf '%s\n' "$lock" >"$BUILDING"
            echo ":: Rebuilding and switching to $FLAKE#$HOST"
            nixos-rebuild switch --flake "$FLAKE#$HOST" --impure
            ;;
        esac
        exit 0
      fi

      # ── Outside: start the unit ───────────────────────────────────────
      # Never stop a rebuild that is running: stopping a switch half-way is
      # how routers used to end up half-activated. A failed one only holds
      # the unit name, so it is cleared.
      if running=$(busy); then
        echo "router-rebuild: $running is still running; wait for it (journalctl -fu $running)" >&2
        exit 75
      fi
      for unit in "$UNIT" nixos-rebuild-switch-to-configuration.service; do
        if [ "$(systemctl show -P ActiveState "$unit")" = failed ]; then
          systemctl reset-failed "$unit"
        fi
      done

      # KillMode=mixed: cancelling SIGTERMs nixos-rebuild alone and SIGKILLs
      # the rest, so nothing gets to react by stopping an activation already
      # under way (that runs in its own nixos-rebuild-switch-to-configuration
      # unit). No --collect: a failed run stays until someone dismisses it.
      systemd-run \
        --unit="$UNIT" \
        --service-type=oneshot \
        --description="$(describe "$op")" \
        --setenv=ROUTER_REBUILD_UNIT=1 \
        --setenv=ROUTER_OP="$op" \
        --property=KillMode=mixed \
        --property=LogRateLimitIntervalSec=0 \
        --property=ExecStopPost="$SELF finish" \
        --no-block \
        --quiet \
        -- "$SELF" "$op" "$FLAKE" "$HOST"
      if [ "$block" = 0 ]; then
        exit 0
      fi

      # Follow this run until it ends. The invocation ID appears once the
      # queued start actually runs.
      inv=
      for _ in $(seq 100); do
        inv=$(systemctl show -P InvocationID "$UNIT")
        [ -n "$inv" ] && break
        sleep 0.1
      done
      journalctl --follow --lines=all --output=cat "_SYSTEMD_INVOCATION_ID=$inv" &
      follower=$!
      trap 'kill "$follower" 2>/dev/null; echo "router-rebuild: still running in $UNIT (journalctl -fu $UNIT)" >&2; exit 130' INT
      while case $(systemctl show -P ActiveState "$UNIT") in activating | deactivating) true ;; *) false ;; esac; do
        sleep 1
      done
      sleep 1
      kill "$follower" 2>/dev/null || true
      wait "$follower" 2>/dev/null || true
      result=$(jq -r --arg inv "$inv" 'select(.invocation == $inv) | .result // empty' "$STATUS" 2>/dev/null || true)
      if [ "$result" = success ]; then
        exit 0
      fi
      echo "router-rebuild: $op failed (''${result:-no result}); full log: journalctl _SYSTEMD_INVOCATION_ID=$inv" >&2
      exit 1
    '';
  };

  # Exits non-zero while router-rebuild runs, so the nightly upgrade (an
  # ExecCondition) waits for the next night instead of racing it.
  routerRebuildIdle = pkgs.writeShellScript "router-rebuild-idle" ''
    [ "$(${pkgs.systemd}/bin/systemctl show -P ActiveState router-rebuild.service)" != activating ]
  '';

  # Keys of the cockpit-managed router config exposed to the web UI as
  # /etc/router/effective.json. Everything serializable; package-typed
  # options (extraPackages, cockpit.package/plugins) are intentionally
  # excluded — those stay in Nix.
  effectiveKeys = [
    "hostName"
    "fqdn"
    "timeZone"
    "stateVersion"
    "diskDevice"
    "bootMode"
    "trunkInterfaces"
    "wan"
    "lan"
    "guest"
    "wireguard"
    "tailscale"
    "dns"
    "hosts"
    "hostGroups"
    "accessPolicies"
    "directory"
    "reporting"
    "suricata"
    "upnp"
    "portForwards"
    "ddns"
    "acme"
    "reverseProxy"
    "cloudflareTunnel"
    "adminUser"
    "wireless"
  ];

  # ── Network topology (continued) ────────────────────────
  # Guest CIDRs, the VLAN/port assignment model, and the networkd-unit
  # helpers also come from modules/topology.nix (see config.router._internal).
  inherit (t)
    brGuest
    guestGW
    guestPrefix
    guestCIDR
    wanPhys
    lanPhys
    guestPhys
    ownedPorts
    netList
    vlanIds
    vlanChild
    childrenOf
    allChildren
    allPhys
    childrenOnPort
    wanIsBridged
    brWAN
    wanIf
    wanNetworkBase
    directWanPort
    parentPorts
    ownerOf
    ownerBridgeOf
    childBridgeOf
    mkPortUnit
    ;

in
{
  options.router = {
    hostName = mkOption {
      type = types.str;
      default = "router";
      description = "Hostname for the router";
    };

    timeZone = mkOption {
      type = types.str;
      default = "America/New_York";
      description = "System timezone";
    };

    stateVersion = mkOption {
      type = types.str;
      default = "25.11";
      description = "NixOS state version";
    };

    diskDevice = mkOption {
      type = types.str;
      default = "/dev/sda";
      description = "Disk device for disko partitioning";
    };

    bootMode = mkOption {
      type = types.enum [
        "uefi"
        "legacy"
      ];
      default = "uefi";
      description = "Boot mode: uefi (systemd-boot) or legacy (GRUB)";
    };

    # ── Cockpit web UI ────────────────────────────────────
    # Browser-based system administration interface, on by default.
    # Accessible from trusted interfaces (LAN + WG) on the
    # configured port (default 9090). The NixOS firewall is not
    # used (openFirewall = false) because nftables already allows
    # all traffic from trusted IFs in the input chain.
    #
    # The default is what keeps it: an installer-image router's
    # /etc/nixos flake (nixos-common) imports only this module
    # and the settings file, not the install-time modules, so an
    # `enable = true` set at install time was gone on the first rebuild.
    cockpit = {
      enable = mkOption {
        type = types.bool;
        default = true;
        visible = false; # Nix-locked; never part of the JSON/UI schema
        description = "Enable the Cockpit web-based system administration UI.";
      };

      port = mkOption {
        type = types.port;
        default = 9090;
        visible = false;
        description = "Port for the Cockpit web interface";
      };

      package = mkOption {
        type = types.package;
        default = pkgs.cockpit;
        defaultText = literalExpression "pkgs.cockpit";
        visible = false;
        description = "Cockpit package to use";
      };

      plugins = mkOption {
        type = types.listOf types.package;
        default = [ ];
        description = "Additional Cockpit plugin packages";
        visible = false;
      };

      allowedOrigins = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Allowed origins for the Cockpit web interface (e.g. [ \"https://router.lan:9090\" ])";
        visible = false;
      };

      showBanner = mkOption {
        type = types.bool;
        default = true;
        description = "Show system banner on the Cockpit login page";
        visible = false;
      };

      settings = mkOption {
        type =
          with types;
          attrsOf (
            attrsOf (oneOf [
              bool
              int
              str
            ])
          );
        default = { };
        description = "Additional cockpit.conf settings as nested attribute set (section → key → value)";
        visible = false;
      };

      flakePath = mkOption {
        type = types.str;
        default = "/etc/nixos";
        visible = false;
        description = ''
          Path to the host flake on the deployed router. `router-rebuild`
          (and so Cockpit's Apply and System page) builds
          `<flakePath>#<hostName>`.
        '';
      };

      settingsFile = mkOption {
        type = types.str;
        default = "/etc/nixos/router-settings.json";
        visible = false;
        description = ''
          Path to the editable JSON config the Cockpit plugin reads and
          writes. The host flake feeds this same file into the router
          module through `nixos-router.lib.settingsModule`, so changes saved
          from the web UI take effect on the next rebuild. The module never
          reads it; it only rewrites it at activation when a settings
          migration upgraded its contents (see `_settingsFile`).
        '';
      };
    };

    # Set by nixos-router.lib.settingsModule (lib/settings.nix), never by hand.
    # When a settings migration changed the JSON this evaluation read,
    # `migrated` holds the upgraded settings and activation writes them back
    # to cockpit.settingsFile — but only if that file still hashes to
    # `rawHash`, so an edit made after the build is never overwritten.
    _settingsFile = mkOption {
      type = types.nullOr types.attrs;
      default = null;
      internal = true;
      description = "Settings file provenance from nixos-router.lib.settingsModule.";
    };

    # ── Admin user ─────────────────────────────────────────
    # The primary admin account. Created as a normal user in the
    # `wheel` group (sudo access). SSH key-only authentication
    # is enforced (password auth disabled in sshd config).
    adminUser = {
      name = mkOption {
        type = types.str;
        default = "admin";
        description = "Admin user account name";
      };

      sshKeys = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "SSH public keys for the admin user";
      };

      initialPassword = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = ''
          Initial password for the admin user, applied only when the account is
          first created (it is what sudo and the Cockpit login take until it is
          changed). World-readable in the Nix store, like every value in this
          file: change it after the first login and then clear it here.
        '';
      };
    };

    extraPackages = mkOption {
      type = types.listOf types.package;
      default = [ ];
      description = "Additional packages to install";
    };
  };

  # ══════════════════════════════════════════════════════════
  #  CONFIG IMPLEMENTATION
  #
  #  This section maps the `router.*` options into concrete NixOS
  #  configuration. It is organized into numbered subsections that
  #  correspond to the router's functional layers:
  #
  #   1. Boot & basics     — Bootloader, hostname, timezone, disko.
  #   2. Kernel            — Sysctl tuning, conntrack, kernel modules.
  #   3. systemd-networkd  — WAN/LAN/Guest/WG interface + DHCPServer.
  #   4. nftables          — Stateful firewall, NAT, DNS hijacking.
  #   5. Technitium DNS    — DNS server, access-policy filtering.
  #   6. Suricata          — Inline IPS (optional).
  #   7. Cockpit           — Web admin UI (optional).
  #   8. Packages          — System packages (diagnostic tools, etc.).
  #   9. Logging           — journald size/retention limits.
  #  10. Hardening         — SSH lockdown, sudo policy.
  #  11. Maintenance       — Nix GC, auto-upgrade.
  # ══════════════════════════════════════════════════════════
  config = {

    # ── 0. Image slimming ────────────────────────────────
    # A router has no users, GUI, fonts, or need for RAID/exotic
    # filesystems.  Stripping these reduces the system closure
    # size and attack surface.

    # The common part: documentation, NixOS' default packages (perl, rsync,
    # strace), mdadm (the router is single-disk by design), and drivers for
    # filesystems it never mounts. NixOS adds back those it does: f2fs (root),
    # vfat (ESP) and ext4 (legacy /boot).
    nixosCommon.slim = {
      enable = true;
      # Suricata writes real log files (threat-protection.nix).
      logrotate = false;
      # The stock locales, which need no build on the router.
      locales = false;
      journalMaxUse = "500M";
    };

    # No Bluetooth hardware targeted by this module.
    hardware.bluetooth.enable = mkDefault false;

    # Fonts serve no purpose on a headless system.
    fonts.fontconfig.enable = false;

    # ── 1. Boot & basics ─────────────────────────────────
    # Selects between systemd-boot (UEFI) and GRUB (legacy BIOS)
    # based on `router.bootMode`. UEFI mode uses a 1G ESP partition
    # formatted as vfat; legacy mode uses a 1M BIOS boot partition.
    # Both use f2fs for the root filesystem with zstd compression,
    # ATGC garbage collection, and noatime for SSD-friendly operation.
    # mkDefault allows host configs to override without conflicts.
    boot.loader =
      if cfg.bootMode == "uefi" then
        {
          efi.canTouchEfiVariables = mkDefault true;
          systemd-boot = {
            configurationLimit = mkDefault 10;
            enable = mkDefault true;
          };
        }
      else
        {
          grub = {
            devices = mkForce [ cfg.diskDevice ];
            efiSupport = false;
            enable = mkDefault true;
          };
        };

    networking.hostName = cfg.hostName;
    time.timeZone = cfg.timeZone;

    disko.devices = {
      disk = {
        main = {
          device = cfg.diskDevice;
          type = "disk";
          content =
            if cfg.bootMode == "uefi" then
              {
                type = "gpt";
                partitions = {
                  ESP = {
                    size = "1G";
                    type = "EF00";
                    content = {
                      type = "filesystem";
                      format = "vfat";
                      mountpoint = "/boot";
                      mountOptions = [
                        "noatime"
                        "umask=0077"
                      ];
                      extraArgs = [
                        "-n"
                        "ESP"
                      ];
                    };
                  };
                  root = {
                    size = "100%";
                    content = {
                      type = "filesystem";
                      format = "f2fs";
                      mountpoint = "/";
                      mountOptions = [
                        "atgc"
                        "compress_algorithm=zstd:1"
                        "compress_cache"
                        "compress_chksum"
                        "compress_extension=*"
                        "gc_merge"
                        "noatime"
                        "nodiscard"
                      ];
                      extraArgs = [
                        "-O"
                        "extra_attr,compression"
                        "-l"
                        "root"
                      ];
                    };
                  };
                };
              }
            else
              {
                type = "gpt";
                partitions = {
                  biosboot = {
                    size = "1M";
                    type = "EF02";
                  };
                  boot = {
                    size = "512M";
                    content = {
                      type = "filesystem";
                      format = "ext4";
                      mountpoint = "/boot";
                      mountOptions = [ "noatime" ];
                      extraArgs = [
                        "-L"
                        "boot"
                      ];
                    };
                  };
                  root = {
                    size = "100%";
                    content = {
                      type = "filesystem";
                      format = "f2fs";
                      mountpoint = "/";
                      mountOptions = [
                        "atgc"
                        "compress_algorithm=zstd:1"
                        "compress_cache"
                        "compress_chksum"
                        "compress_extension=*"
                        "gc_merge"
                        "noatime"
                        "nodiscard"
                      ];
                      extraArgs = [
                        "-O"
                        "extra_attr,compression"
                        "-l"
                        "root"
                      ];
                    };
                  };
                };
              };
        };
      };
    };

    # ── 2. Kernel — perf + conntrack ──────────────────
    # Per-interface forwarding and rp_filter are managed by
    # systemd-networkd (IPv4Forwarding, IPv4ReversePathFilter in
    # each .network unit). The sysctl defaults here apply to
    # interfaces not yet configured by networkd (e.g. during early
    # boot or for dynamically created interfaces).
    #
    # Tuning rationale:
    #   rp_filter=1:          Strict reverse-path filtering by default
    #                         (networkd overrides per-interface as needed).
    #   rmem/wmem_max=25MB:   Allows large socket buffers for high-throughput
    #                         forwarding and Suricata packet capture.
    #   netdev_max_backlog:   Increases the per-CPU input queue to handle
    #                         burst traffic without drops.
    #   nf_conntrack_max:     131K entries supports ~65K concurrent NAT
    #                         sessions (each needs 2 conntrack entries).
    #
    # Hardening:
    #   accept_redirects=0:   ICMP redirects from a LAN or WireGuard host
    #                         must not rewrite the router's routes.
    #   send_redirects=0:     the router is every segment's only gateway,
    #                         so it has no better next hop to point at.
    #   accept_source_route=0: never honour source-routed packets.
    #   dmesg/kptr_restrict:  kernel log and pointers are root-only.
    #   unprivileged_bpf_disabled / bpf_jit_harden: only root loads BPF,
    #                         and JIT-compiled programs are hardened.
    boot.kernel.sysctl = {
      "net.ipv4.conf.default.rp_filter" = 1;
      "net.ipv6.conf.all.forwarding" = 1;
      "net.core.rmem_max" = 26214400;
      "net.core.wmem_max" = 26214400;
      "net.core.netdev_max_backlog" = 5000;
      "net.netfilter.nf_conntrack_max" = 131072;

      "net.ipv4.conf.all.accept_redirects" = 0;
      "net.ipv4.conf.default.accept_redirects" = 0;
      "net.ipv4.conf.all.secure_redirects" = 0;
      "net.ipv4.conf.default.secure_redirects" = 0;
      "net.ipv4.conf.all.send_redirects" = 0;
      "net.ipv4.conf.default.send_redirects" = 0;
      "net.ipv4.conf.all.accept_source_route" = 0;
      "net.ipv4.conf.default.accept_source_route" = 0;
      "net.ipv6.conf.all.accept_redirects" = 0;
      "net.ipv6.conf.default.accept_redirects" = 0;
      "net.ipv6.conf.all.accept_source_route" = 0;
      "net.ipv6.conf.default.accept_source_route" = 0;
      "kernel.dmesg_restrict" = 1;
      "kernel.kptr_restrict" = 2;
      "kernel.unprivileged_bpf_disabled" = 1;
      "net.core.bpf_jit_harden" = 2;
    };

    # nf_conntrack:      Required for stateful NAT and ct state matching
    #                    in nftables rules.
    # nfnetlink_queue:   Required for Suricata's NFQUEUE inline mode.
    #                    Loaded unconditionally so the module is available
    #                    even if Suricata is enabled later without rebuild.
    boot.kernelModules = [
      "nf_conntrack"
      "nfnetlink_queue"
    ];

    # The cockpit-router plugin reads /etc/router/effective.json to show
    # the *applied* config (defaults + Nix overrides) and to detect which
    # fields are locked in Nix. The /etc copy is 0600, but its source is a
    # world-readable store path like the rest of the evaluated config, so
    # nothing in it is secret by virtue of the mode: real secrets are paths
    # to root-owned files (*TokenFile, bindPasswordFile, privateKeyFile), and
    # adminUser.initialPassword is a bootstrap value to clear after install
    # (see the warning below).
    # Persist a settings migration (see `_settingsFile`). The rewritten file
    # is exactly /etc/router/applied-settings.json below, so Cockpit shows no
    # pending change for it. The previous contents are kept beside it as
    # *.pre-migration.
    system.activationScripts.routerSettingsMigrate =
      mkIf (cfg._settingsFile != null && (cfg._settingsFile.migrated or null) != null)
        (
          let
            # Pretty-printed like Cockpit writes it, so diffs stay readable.
            migratedFile = pkgs.runCommand "router-settings.json" { nativeBuildInputs = [ pkgs.jq ]; } ''
              jq . ${pkgs.writeText "router-settings.min.json" (builtins.toJSON cfg._settingsFile.migrated)} > $out
            '';
          in
          ''
            f=${escapeShellArg cfg.cockpit.settingsFile}
            if [ -f "$f" ] && [ "$(sha256sum "$f" | cut -d' ' -f1)" = ${escapeShellArg cfg._settingsFile.rawHash} ]; then
              cp -p "$f" "$f.pre-migration"
              cat ${migratedFile} > "$f.migrating"
              chmod --reference="$f" "$f.migrating"
              chown --reference="$f" "$f.migrating"
              mv -f "$f.migrating" "$f"
              echo "router: upgraded $f to the current settings format (previous: $f.pre-migration)"
            fi
          ''
        );

    environment.etc."router/effective.json" = mkIf cfg.cockpit.enable {
      mode = "0600";
      text = builtins.toJSON (genAttrs effectiveKeys (k: cfg.${k}));
    };

    # The settings file as this generation was built from it (migrated, so in
    # the shape activation leaves on disk). Cockpit diffs the editable file
    # against it: whatever differs is saved but not applied, and a field the
    # two agree on that effective.json does not is locked in Nix. Being part
    # of the generation, it is right however the system was rebuilt — from
    # the web UI, a shell, the nightly upgrade or a rollback — and never
    # races an edit saved while a rebuild ran. Absent when the host flake
    # does not load its settings through lib.settingsModule; Cockpit then
    # has no baseline and says so. Same exposure as effective.json above.
    environment.etc."router/applied-settings.json" =
      mkIf (cfg.cockpit.enable && cfg._settingsFile != null)
        {
          mode = "0600";
          text = builtins.toJSON cfg._settingsFile.settings;
        };

    systemd.services.flake-update = {
      unitConfig = {
        Description = "Update flake inputs";
        StartLimitIntervalSec = 300;
        StartLimitBurst = 5;
      };
      serviceConfig = {
        # The Nix router-rebuild runs: Determinate Nix and NixOS' write the same lock differently,
        # and it rebuilds when the lock differs from the one last applied.
        ExecStart = "${config.nix.package}/bin/nix flake update --flake /etc/nixos/";
        Restart = "on-failure";
        RestartSec = "30";
        Type = "oneshot"; # Ensure that it finishes before starting nixos-upgrade
        User = "root";
        # Skipped (not failed) while router-rebuild runs; so is nixos-upgrade.
        ExecCondition = "${routerRebuildIdle}";
      };
      after = [ "network-online.target" ];
      before = [ "nixos-upgrade.service" ];
      requiredBy = [ "nixos-upgrade.service" ];
      wants = [ "network-online.target" ];
      path = [
        config.nix.package
        pkgs.git
        pkgs.host
      ];
    };

    # Two rebuilds must never overlap: a rebuild the admin started (router-
    # rebuild, which in turn refuses to start while this one runs) makes the
    # nightly upgrade skip that night.
    systemd.services.nixos-upgrade.serviceConfig = mkIf config.system.autoUpgrade.enable {
      ExecCondition = "${routerRebuildIdle}";
      # Runs only after a success, so `router-rebuild update` can skip what the
      # night already did and still retry what it failed to do.
      ExecStartPost = pkgs.writeShellScript "record-applied-lock" ''
        ${pkgs.coreutils}/bin/mkdir -p ${dirOf appliedLock}
        ${pkgs.coreutils}/bin/sha256sum ${escapeShellArg "${cfg.cockpit.flakePath}/flake.lock"} >${appliedLock} || true
      '';
    };

    # ── 7. Web UI — Cockpit ─────────────────────────────
    # Cockpit provides a browser-based admin interface for system
    # monitoring, service management, and terminal access. It's
    # only accessible from trusted networks (LAN + WG) via the
    # nftables input chain — openFirewall is disabled since we
    # manage access through nftables, not the NixOS firewall.
    services.cockpit = mkIf cfg.cockpit.enable {
      enable = true;
      port = cfg.cockpit.port;
      package = cfg.cockpit.package;
      plugins = [ cockpitRouterPlugin ] ++ cfg.cockpit.plugins;
      openFirewall = false; # managed by nftables (LAN/WG already accepted)
      showBanner = cfg.cockpit.showBanner;
      # HTTPS only. AllowUnencrypted is left at its default (false), so
      # cockpit-tls redirects plain HTTP to https instead of serving the login
      # over it. The login password is also the admin's sudo password, and a
      # browser given `router.lan:9090` without a scheme tries http first, so
      # serving http would put that password on the LAN (and the Wi-Fi) in
      # clear text. The price is the self-signed certificate's warning, once
      # per browser.
      #
      # Setting WebService.Origins at all makes it the EXCLUSIVE allow-list:
      # cockpit only falls back to accepting the request's own scheme+host
      # when the key is absent entirely (cockpit_web_service_create_socket).
      # So every name the router is reached by is listed, with and without
      # the port (the latter for a reverse proxy in front on :443). That
      # includes each WireGuard tunnel's own address, which is what a remote
      # client naturally opens; a tunnel the UI has just created has no
      # address yet.
      #
      # Each origin is an fnmatch() glob, so an IPv6 address's brackets are
      # backslash-escaped, as cockpit.conf(5) asks: bare, "[fd00::1]" is a
      # character class that refuses the browser's "https://[fd00::1]" and
      # accepts "https://f". The INI generator and cockpit's parser both pass
      # the backslashes through. The rest matches literally, so an IPv6
      # address works only in the compressed form browsers send
      # (fd00:100::1, not fd00:0100:0::1).
      #
      # Via allowed-origins rather than settings.WebService.Origins: it is a
      # list option the nixpkgs module folds into Origins itself, so this merges
      # with its own default instead of mkForce discarding it.
      allowed-origins =
        let
          port = toString cfg.cockpit.port;
          tunnelIPs = filter (a: a != "") (map (wg: head (splitString "/" wg.address)) wgInterfaces);
          asHost = a: if netLib.familyOf a == "ipv6" then "\\[${a}\\]" else a;
          hosts = [
            lanGW
            "${cfg.hostName}.local"
            "${cfg.hostName}.${cfg.lan.domain}"
          ]
          ++ map asHost tunnelIPs;
        in
        concatMap (h: [
          "https://${h}"
          "https://${h}:${port}"
        ]) hosts
        ++ cfg.cockpit.allowedOrigins;

      settings = cfg.cockpit.settings;
    };

    # A pause after each failed password, so the Cockpit login (whose password
    # is also the sudo password) cannot be guessed at wire speed from the LAN.
    # A delay rather than faillock: locking the only admin account out would
    # hand anyone on the LAN a way to shut the owner out of their router.
    security.pam.services = mkMerge [
      { sudo.failDelay.enable = true; }
      (mkIf cfg.cockpit.enable { cockpit.failDelay.enable = true; })
    ];

    systemd.tmpfiles.rules =
      optionals cfg.cockpit.enable [
        # State dir for the cockpit-router plugin (the Technitium API token,
        # see dns-technitium.nix). Root-only. applied.json is the snapshot
        # older versions of the plugin wrote after each apply, replaced by
        # /etc/router/applied-settings.json.
        "d /var/lib/cockpit-router 0700 root root -"
        "r /var/lib/cockpit-router/applied.json - - - -"
        # router-rebuild's status file (see routerRebuild), world-readable so
        # the web UI follows a rebuild even with Limited access.
        "d /run/cockpit-router 0755 root root -"
      ]
      # The settings file carries adminUser.initialPassword. Installers
      # before the installer's 0600 fix seeded it 0644, and so did
      # Cockpit saves before the plugin set the mode; `z` corrects an existing
      # file on every boot and switch. Only an absolute path is a real file
      # on the router (a test may point it at a relative one).
      ++ optional (hasPrefix "/" cfg.cockpit.settingsFile) "z ${cfg.cockpit.settingsFile} 0600 root root -";

    # ── 8. Packages ──────────────────────────────────────
    # Baseline diagnostic tools for router troubleshooting:
    #   tcpdump:        Packet capture and analysis.
    #   htop:           Interactive process/resource monitor.
    #   ethtool:        NIC diagnostics (link speed, offloading, etc.).
    #   iftop:          Real-time per-connection bandwidth monitor.
    #   conntrack-tools: Inspect/manage the nf_conntrack table.
    #   jq:             JSON processing (useful for Suricata eve.json).
    #   iperf3:         Network throughput testing.
    # Suricata and wireguard-tools are added conditionally.
    environment.systemPackages =
      with pkgs;
      [
        conntrack-tools
        ethtool
        htop
        iftop
        iperf3
        jq
        service-wrapper
        tcpdump
      ]
      ++ [
        # router-rebuild apply|check|update|rollback: the one way the router
        # rebuilds on request — from a shell, and from Cockpit's System page
        # and Apply. Each run happens in the transient router-rebuild.service,
        # so it outlives the SSH session or browser tab that started it, two
        # never overlap, and the web UI follows any of them (its status file
        # and journal). Targets the router's configured flake path and host.
        #
        # writeShellApplication, not writeShellScriptBin: it pins PATH to
        # runtimeInputs instead of inheriting whatever the caller's shell
        # has. `nix flake update` shells out to `git` to stage the rewritten
        # flake.lock whenever the flake lives in a git tree — /etc/nixos is
        # one — and nothing here installs git system-wide, so from a login
        # shell the update died with `executing "git": No such file or
        # directory` *after* it had already rewritten the lock. The same
        # reason flake-update.service carries git on its own `path`.
        # writeShellApplication also runs shellcheck at build time.
        routerRebuild
        # The name the docs and existing routers know for `router-rebuild
        # update`; `system-upgrade [FLAKE] [HOST]` still targets another flake.
        (writeShellApplication {
          name = "system-upgrade";
          text = ''
            exec ${routerRebuild}/bin/router-rebuild update "$@"
          '';
        })
      ]
      ++ optional cfg.suricata.enable suricata
      ++ optional (cfg.wireguard != { }) wireguard-tools
      ++ cfg.extraPackages;

    # ── 9. Logging ──────────────────────────────────────
    # Keep 30 days of journal, and no more than 500 MB (nixosCommon.slim,
    # above), so it cannot fill a small eMMC/SSD appliance.
    services.journald.settings.Journal.MaxRetentionSec = "30day";

    # ── 10. Hardening ────────────────────────────────────
    # SSH is the primary remote management interface. Security:
    #   • PermitRootLogin=no: root has no keys of its own; the admin
    #     user signs in and uses sudo.
    #   • PasswordAuthentication=false: keys only for all users.
    #   • KbdInteractiveAuthentication=false: disables challenge-response.
    #   • openFirewall=false: access controlled by nftables (trusted IFs).
    #   • wheelNeedsPassword=true: sudo requires the user's password
    #     even for wheel group members (defense against stolen SSH keys).
    services.openssh = {
      enable = true;
      settings = {
        PermitRootLogin = "no";
        PasswordAuthentication = false;
        KbdInteractiveAuthentication = false;
      };
      openFirewall = false;
    };

    security.sudo.wheelNeedsPassword = true;

    warnings = optional (cfg.adminUser.initialPassword != null) ''
      router.adminUser.initialPassword is set. It only takes effect when the
      admin account is first created, and it sits world-readable in the Nix
      store (and in router-settings.json). Once the router is installed,
      change the password (Cockpit → Accounts, or `passwd`) and clear
      initialPassword from the settings.
    '';

    users.users.${cfg.adminUser.name} = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
      initialPassword = cfg.adminUser.initialPassword;
      openssh.authorizedKeys.keys = cfg.adminUser.sshKeys;
    };

    # ── 11. Maintenance ──────────────────────────────────
    # Automated housekeeping:
    #   • Nix GC and deduplication: weekly, keeping generations 30 days.
    #     Keeps disk usage bounded on long-running routers.
    #   • Auto-upgrade: daily at 03:00, rebooting if the kernel moved.
    #   • Binary cache: the project's Cachix cache, below.
    #   • Flakes + nix-command enabled for modern Nix CLI.
    #
    # nixosCommon.upgrade is not used: Cockpit's System page follows
    # nixos-upgrade.service and router-rebuild, and a router may reboot itself.
    nixosCommon.nix = {
      enable = true;
      gc.keepDays = 30;
      # Only this project's cache, below.
      caches.nixCommunity = false;
    };
    nix = {
      settings = {
        # Only root and admins talk to the Nix daemon. No service account
        # needs it, so a compromised one gets no build or store access.
        allowed-users = [
          "root"
          "@wheel"
        ];

        # The project's binary cache. It holds what cache.nixos.org cannot
        # serve: the Technitium DNS apps (a .NET build from source),
        # router-dns-tools, suricata-update-preflight, the Cockpit plugin
        # bundle, and the NixOS system derivations. CI builds and pushes them
        # (.github/workflows/checks.yml, `cache` job) from THIS repository's
        # lock, so a router hits it when its nixpkgs is that lock's — which is
        # why the host flake follows `nixos-router/nixpkgs` rather than
        # tracking nixos-unstable on its own (local/flake.nix).
        #
        # Adding a substituter is a trust decision: whoever holds this
        # cache's signing key can put any store path on any router running
        # this module, the power cache.nixos.org already has. The keypair is
        # generated and held by Cachix, so no private key lives in this
        # repository; CI pushes with an auth token alone. Priority 41 sits
        # behind cache.nixos.org (40), which the NixOS module appends itself.
        # Same key as `nixConfig` in flake.nix; keep them equal.
        substituters = [ "https://nixos-router.cachix.org?priority=41" ];
        trusted-public-keys = [
          "nixos-router.cachix.org-1:SVg1w5V/8cCwagilNr0r64yhGEjnP/p71J10ULx9v+o="
        ];
        # Determinate Nix is not in cache.nixos.org: without its cache, a machine that moves to it
        # compiles it. Once there, its daemon adds the cache by itself.
        extra-substituters = [ "https://install.determinate.systems" ];
        extra-trusted-public-keys = [
          "cache.flakehub.com-3:hJuILl5sVK4iKm86JzgdXW12Y2Hwd5G07qKtHTOcDCM="
        ];
      };
    };

    system = {
      autoUpgrade = {
        enable = mkDefault true;
        # Same flake target as the `system-upgrade` script and the Cockpit
        # System page (router.cockpit.flakePath), so all three rebuild from
        # one configured location instead of a hardcoded path.
        flake = "${cfg.cockpit.flakePath}#${cfg.hostName}";
        allowReboot = mkDefault true;
        # nixos-router only: the host flake's nixpkgs follows
        # nixos-router/nixpkgs, so moving nixos-router moves nixpkgs to the
        # rev CI built and cached. Updating nixpkgs on its own would float it
        # past that lock, off the cache and out of step with the Technitium
        # apps pinned there.
        flags = mkDefault [
          "--refresh"
          "--update-input"
          "nixos-router"
        ];
        dates = mkDefault "03:00";
      };
      stateVersion = cfg.stateVersion;
    };
  };
}
