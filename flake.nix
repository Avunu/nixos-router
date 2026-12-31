# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  NixOS Router — Declarative Home/Office Router Configuration               ║
# ║                                                                            ║
# ║  A single-flake NixOS module that turns a multi-NIC machine into a fully   ║
# ║  featured router with:                                                     ║
# ║    • systemd-networkd managed WAN (DHCP) + LAN/Guest bridges w/ DHCPServer ║
# ║    • nftables stateful firewall with NAT, DNS hijacking, DoT blocking      ║
# ║    • Technitium DNS filtering + per-group access policies on :53           ║
# ║    • Avahi mDNS for hostname resolution (router.local)                     ║
# ║    • WireGuard VPN tunnels with full LAN ↔ WAN ↔ WG routing                ║
# ║    • Tailscale / Headscale node: subnet router and optional exit node      ║
# ║    • Optional Suricata IPS inline via NFQUEUE                              ║
# ║    • Optional Cockpit web UI for administration                            ║
# ║    • Disko-based declarative disk partitioning (UEFI or legacy)            ║
# ║                                                                            ║
# ║  Usage:                                                                    ║
# ║    Import `nixosModules.router` and set the `router.*` options in your     ║
# ║    host configuration. See the MODULE OPTIONS section for all settings.    ║
# ║                                                                            ║
# ║  Architecture:                                                             ║
# ║    DNS flow: clients → Technitium DNS (:53) → DoH upstream                ║
# ║    mDNS: clients → Avahi (multicast) for .local resolution                ║
# ║    Traffic:  LAN/Guest/WG → nftables (→ Suricata NFQUEUE) → NAT → WAN     ║
# ╚══════════════════════════════════════════════════════════════════════════════╝
{
  description = "NixOS Router";

  # The project's binary cache, for the consumers modules/system.nix cannot
  # reach: CI, and anyone building this flake on a machine that is not already
  # a router. The module's nix.settings take effect only once the system they
  # configure exists, which is after the build they would have accelerated.
  # (A network deploy builds local/flake.nix, not this flake, so that file
  # carries the same block.)
  #
  # Nix honours this only for a trusted user who accepts it — a prompt the
  # first time, or `--accept-flake-config` — and everyone else gets a warning
  # and a local build, which is fine. Same key as modules/system.nix; keep
  # them equal.
  nixConfig = {
    extra-substituters = [ "https://nixos-router.cachix.org" ];
    extra-trusted-public-keys = [
      "nixos-router.cachix.org-1:SVg1w5V/8cCwagilNr0r64yhGEjnP/p71J10ULx9v+o="
    ];
  };

  # ── Flake Inputs ────────────────────────────────────────────────────────────
  # nixpkgs:   NixOS unstable channel — provides all packages and the NixOS
  #            module system. Unstable is used for the latest kernel, networkd,
  #            and security patches.
  # git-hooks: Pre-commit hook runner (nixfmt formatting, flake check).
  # disko:     Declarative disk partitioning — generates partition layouts from
  #            Nix expressions, supporting both UEFI (GPT+ESP) and legacy
  #            (GPT+BIOS boot) modes.
  # technitium-dns, technitium-library: Source-only inputs for the Technitium
  #            DNS Server, compiled from source by pkgs/technitium-dns-server
  #            (and, from the same tree, the DNS apps in pkgs/technitium-apps).
  #            nixpkgs' technitium-dns-server is not used at all, so the
  #            router can run a release newer than nixpkgs carries. The two
  #            refs are one release: the server is `vX.Y.Z` and its library is
  #            `dns-server-vX.Y.Z`. Move them together with
  #            `nix develop -c update-deps` (which also regenerates the NuGet
  #            locks); checks.technitium-version fails if they ever differ.
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    git-hooks = {
      url = "github:cachix/git-hooks.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    disko = {
      url = "github:nix-community/disko";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    nixos-install-helper = {
      url = "github:Avunu/nixos-install-helper";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.disko.follows = "disko";
    };
    technitium-dns = {
      url = "github:TechnitiumSoftware/DnsServer/v15.6.2";
      flake = false;
    };
    technitium-library = {
      url = "github:TechnitiumSoftware/TechnitiumLibrary/dns-server-v15.6.2";
      flake = false;
    };
  };

  outputs =
    inputs@{
      self,
      nixpkgs,
      ...
    }:
    let
      lib = nixpkgs.lib;

      # The Technitium release the technitium-dns input holds, read from its
      # own project file (see the file for why not a literal here).
      technitiumVersion = import ./pkgs/technitium-dns-server/version.nix {
        inherit lib;
        src = inputs.technitium-dns;
      };

      forAllSystems = lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];

      # Installer surface (nixos-install-helper). The router settings round-trip
      # through the existing FLAT local/router-settings.json — the same file the
      # Cockpit UI reads/writes — and its derived schema feeds the Cockpit build.
      ih = inputs.nixos-install-helper.lib.mkProject (
        {
          inherit nixpkgs self;
          system = "x86_64-linux";
          # Nothing else goes here: the router's /etc/nixos flake imports only
          # nixosModules.router and the settings file, so a Nix-only setting
          # added alongside would be lost on the first rebuild. Make it the
          # module's default instead (as router.cockpit.enable is).
          installModules = [ self.nixosModules.router ];
          optionRoots = [ "router" ];
          flakeStyle = "local";
          # The release branch (see local/flake.nix). Without the ref this would
          # follow the default branch, `develop`.
          upstream = "github:Avunu/nixos-router/main";
          # No generic guided ISO. The guided image bakes the router modules
          # evaluated with NO settings, but a router with no settings is not a
          # router: network.nix asserts that a WAN uplink, a LAN port and at least
          # one physical interface are assigned, and those are the last things that
          # can be guessed generically. The guided installer could not fill them in
          # either — it prompts for `guidedPrompts` paths, which are string-typed
          # only, and `lan.interfaces` is a list. Every router is delivered per-site
          # from a settings JSON via the unattended ISO (local/build-iso.sh) or the
          # network deploy, both of which remain.
          guided = false;
          # Per-root FLAT settings for the per-host install systems: the file holds
          # router.* values at top level and the helper applies it as
          # `{ router = mkDefault <flat> }` — the same shape as the runtime
          # /etc/nixos/router-settings.json the Cockpit UI edits.
          settingsFiles.router = ./local/install-settings.json;
          hints = {
            diskDevice = "disk-device";
            "wan.interface" = "net-iface";
          };
        }
        # The installed router's /etc/nixos flake takes nixpkgs from this
        # repository's lock rather than tracking nixos-unstable itself: that is
        # the rev CI builds and pushes to the binary cache.
        # Passed only when the locked nixos-install-helper knows the argument
        # (Avunu/nixos-install-helper, `nixpkgsFromUpstream`) — mkProject takes
        # no `...`, so an unknown one fails evaluation — which lets the lock
        # bump that brings it in switch it on with no edit here. Once that has
        # landed, fold it into the attrset above.
        // lib.optionalAttrs (
          (lib.functionArgs inputs.nixos-install-helper.lib.mkProject) ? nixpkgsFromUpstream
        ) { nixpkgsFromUpstream = true; }
      );

      # The Cockpit UI validates the FLAT router-settings.json, so flatten the
      # install-helper's per-root schema ({ properties.router = {...} }) down to
      # the router subtree. cockpit.* is Nix-locked (Cockpit-managed) and never
      # part of the JSON/UI surface, so its options are marked visible = false
      # in modules/system.nix and drop out of the derived schema.
      flatRouterSchema =
        (ih.settingsSchema.properties.router or {
          type = "object";
          additionalProperties = false;
          properties = { };
        }
        )
        // {
          "$schema" = "http://json-schema.org/draft-07/schema#";
        };
    in
    {
      # ── Pre-commit checks ────────────────────────────────────────────────────
      # nixfmt:        auto-formats .nix files on commit
      # flake-checker: runs `nix flake check` to catch evaluation errors
      checks = forAllSystems (
        system:
        {
          # NixOS VM test: boots the router with Suricata and checks the IPS
          # integration end-to-end. Build/run with:
          #   nix build .#checks.<system>.suricata-vm
          suricata-vm = import ./tests/suricata.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # NixOS VM test: Technitium access-protection stack end-to-end
          # (policies, static leases, logd pipeline, block page, reports).
          #   nix build .#checks.<system>.technitium-vm
          technitium-vm = import ./tests/technitium.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # NixOS VM test: LAN ↔ guest segmentation across the forward chain —
          # LAN→guest must be reachable, guest→LAN must stay one-way, both with
          # and without Suricata attached to the chain's NFQUEUE hop.
          #   nix build .#checks.<system>.guest-access-vm
          guest-access-vm = import ./tests/guest-access.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # The suricata-update source-index preflight, against corrupt-cache
          # fixtures. A wedged index takes rule updates down until someone
          # deletes the file by hand, so the self-heal needs its own guard.
          #   nix build .#checks.<system>.suricata-update-preflight
          suricata-update-preflight = import ./tests/suricata-update-preflight.nix {
            pkgs = nixpkgs.legacyPackages.${system}.extend self.overlays.router;
          };

          # Eval-only guard on Suricata's config and logs: the config file as
          # Suricata parses it (log outputs, stats), the logrotate stanza, the
          # suppression-address assertion, and the build-time `suricata -T`
          # check failing the rebuild on a broken extra rule (and its
          # checkRulesAtBuild opt-out). All of these used to fail silently or
          # only after the switch.
          #   nix build .#checks.<system>.suricata-eval
          suricata-eval = import ./tests/suricata-eval.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # The Cockpit plugin's own checks — format, lint, type-aware lint,
          # tsc, and the node --test suite. The plugin PACKAGE only runs
          # `npm run build` (npmBuildScript), so without this none of them gate
          # anything: a predicate that silently greyed out a whole page shipped
          # green.
          #   nix build .#checks.<system>.cockpit-router
          cockpit-router =
            nixpkgs.legacyPackages.${system}.runCommand "cockpit-router-checks"
              {
                nativeBuildInputs = [ nixpkgs.legacyPackages.${system}.nodejs ];
              }
              ''
                cp -r ${./pkgs/cockpit-router} plugin
                chmod -R u+w plugin
                cd plugin
                # A real directory of symlinks, not one symlink into the store:
                # oxlint --type-aware resolves types through it, and against a
                # single store symlink every import came back as an `error` type,
                # failing ~130 rules that pass in the dev shell (whose
                # linkNodeModulesHook also materialises a real directory).
                cp -r ${
                  (nixpkgs.legacyPackages.${system}.importNpmLock.buildNodeModules {
                    npmRoot = ./pkgs/cockpit-router;
                    inherit (nixpkgs.legacyPackages.${system}) nodejs;
                  })
                }/node_modules node_modules
                chmod -R u+w node_modules
                mkdir -p pkg
                ln -s ${nixpkgs.legacyPackages.${system}.cockpit.src}/pkg/lib pkg/lib
                export HOME=$TMPDIR
                npm run check
                touch $out
              '';

          # Eval-only guard that the two Technitium source inputs — the server
          # and its class library — are one release. Both are pinned to TAGS
          # that dependency automation never moves, and nothing else ties the
          # pair together; a library from another release can compile and then
          # fail at runtime.
          #   nix build .#checks.<system>.technitium-version
          technitium-version = import ./tests/technitium-version.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            inherit technitiumVersion;
          };

          # Sandbox lint of the docs for what only this repository can check:
          # front matter and the source paths a page's `code` list names, a
          # colon that Jx turns into a directive and uses to delete text, and
          # images with no alt text. The shared documentation site checks the
          # rest of a page.
          #   nix build .#checks.<system>.docs-lint
          docs-lint = import ./tests/docs-lint.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            src = self;
          };

          # What the compiled server and apps actually contain: ReadyToRun
          # images, the runtime feature switches, and no web console — all of
          # which fail silently if a flag stops applying or upstream moves a
          # folder.
          #   nix build .#checks.<system>.technitium-server
          technitium-server =
            let
              routerPkgs = nixpkgs.legacyPackages.${system}.extend self.overlays.router;
            in
            import ./tests/technitium-server.nix {
              pkgs = nixpkgs.legacyPackages.${system};
              server = routerPkgs.technitium-dns-server;
              apps = routerPkgs.technitium-dns-apps;
            };

          # Eval-only guard that something always answers LAN :53 — the
          # DHCP advert and the :53 DNAT are not gated on technitium.enable.
          #   nix build .#checks.<system>.dns-fallback
          dns-fallback = import ./tests/dns-fallback.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # Eval-only guard on split-horizon DNS: which zone a record lands
          # in, whether that zone forwards the rest of its domain onward or
          # blackholes it, and whether a device name that is not a DNS label
          # is dropped rather than published as garbage. All of it is decided
          # in Nix before a single API call, and all of it fails silently.
          #   nix build .#checks.<system>.dns-overrides
          dns-overrides = import ./tests/dns-overrides.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # Eval-only guard on the wireless controllers. Most of what matters
          # there fails silently: DHCP option 43 is merged into a networkd unit
          # another module owns, the UniFi database's isolation is the ABSENCE
          # of an nftables rule, and OpenWISP crashes on import if any of four
          # env vars is missing from any of five containers.
          #   nix build .#checks.<system>.wireless-eval
          wireless-eval = import ./tests/wireless-eval.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # Eval-only guard on host-based, dual-stack port forwards: the DNAT
          # and pinhole rules each forward produces (nft --check'd), the
          # split-horizon and DDNS wiring for public host names, and that every
          # misconfiguration is rejected with a message naming the forward.
          #   nix build .#checks.<system>.port-forwards-eval
          port-forwards-eval = import ./tests/port-forwards-eval.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # Eval-only guard on WireGuard tunnels: the router's forwarding and
          # rp_filter settings land in the one networkd unit that matches the
          # tunnel (the one nixpkgs writes too), and Cockpit accepts a login
          # at each tunnel's own address.
          #   nix build .#checks.<system>.wireguard-eval
          wireguard-eval = import ./tests/wireguard-eval.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # Eval-only guard on the Tailscale node: the flags `tailscale up`
          # gets and the auth key's absence from them, the firewall rules with
          # and without the exit node (nft --check'd), the login script's
          # decision when to spend the auth key, and every bad setting
          # rejected with a message naming it.
          #   nix build .#checks.<system>.tailscale-eval
          tailscale-eval = import ./tests/tailscale-eval.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # NixOS VM test: the router on a real Headscale tailnet — login from
          # the key file, subnet routes both ways, the exit node, and all of it
          # surviving a firewall reload and a tailscaled restart.
          #   nix build .#checks.<system>.tailscale-vm
          tailscale-vm = import ./tests/tailscale.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # Eval-only guard on the settings loader every router reads its JSON
          # through: old-shape settings are upgraded (and the file rewritten at
          # activation) instead of failing the rebuild on a retired option.
          #   nix build .#checks.<system>.settings-loader
          settings-loader = import ./tests/settings-loader.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            settingsLib = self.lib;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # Eval-only guard on hostname-based ingress: the reverse proxy's
          # nft redirects (WAN + hairpin, sparing the Block Page's gateway
          # addresses and IPv6 pinholes), one ACME certificate per route with
          # the right challenge, the Cloudflare Tunnel's ingress, and every
          # cross-feature name clash rejected with a message naming it.
          #   nix build .#checks.<system>.ingress-eval
          ingress-eval = import ./tests/ingress-eval.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # router-cloudflare-tunnel against the same fake Cloudflare API:
          # tunnel creation and credentials, CNAME take-over and restore, a
          # tunnel deleted behind its back, and teardown.
          #   nix build .#checks.<system>.cloudflare-tunnel
          cloudflare-tunnel = import ./tests/cloudflare-tunnel.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerDnsTools = (nixpkgs.legacyPackages.${system}.extend self.overlays.router).router-dns-tools;
          };

          # router-ddns against a fake Cloudflare API in the build sandbox (no
          # VM): names held by CNAMEs are taken over, and the CNAMEs restored
          # when the names are dropped — also when a name moves between
          # dynamic DNS and the tunnel.
          #   nix build .#checks.<system>.ddns-cloudflare
          ddns-cloudflare = import ./tests/ddns-cloudflare.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerDnsTools = (nixpkgs.legacyPackages.${system}.extend self.overlays.router).router-dns-tools;
          };

          # NixOS VM test: port forwards on the wire — IPv4 DNAT to the host's
          # staticIp, IPv6 pinholes to exactly the host's own address, per-family
          # source restrictions — and router-ddns publishing the router's and a
          # host's addresses into a fake Cloudflare API.
          #   nix build .#checks.<system>.port-forwards-vm
          port-forwards-vm = import ./tests/port-forwards.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # NixOS VM test: the reverse proxy on the wire — an HTTP-01
          # certificate issued by a test CA through the WAN :80 redirect,
          # HTTPS by name over both families with the full chain, the HTTP
          # redirect, hairpin from the LAN, and a reload that keeps serving.
          #   nix build .#checks.<system>.reverse-proxy-vm
          reverse-proxy-vm = import ./tests/reverse-proxy.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # NixOS VM test: `router-rebuild update` — when it may skip the rebuild,
          # and that a failed update is tried again rather than reported as
          # "Already up to date".
          #   nix build .#checks.<system>.router-rebuild-vm
          router-rebuild-vm = import ./tests/router-rebuild.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          # NixOS VM test: the podman substrate itself — static IPs on the
          # container bridge, host-service reachability from a container, a
          # published port on the LAN address, and that all of it survives the
          # nftables reload a `nixos-rebuild switch` performs.
          #   nix build .#checks.<system>.wireless-podman-vm
          wireless-podman-vm = import ./tests/wireless-podman.nix {
            pkgs = nixpkgs.legacyPackages.${system};
            routerModule = self.nixosModules.router;
            baseSettings = builtins.fromJSON (builtins.readFile ./local/router-settings.json);
          };

          pre-commit = inputs.git-hooks.lib.${system}.run {
            src = ./.;
            hooks = {
              nixfmt = {
                enable = true;
                package = nixpkgs.legacyPackages.${system}.nixfmt;
              };
            };
          };
        }
        // lib.optionalAttrs (system == "x86_64-linux") {
          # Single-source guard: the committed Cockpit schema must equal the
          # schema derived from the router.* options. Regenerate on drift:
          #   nix build .#packages.x86_64-linux.settingsSchema-router \
          #     && jq -S . result > pkgs/cockpit-router/src/router-settings.schema.json
          router-schema-fresh =
            nixpkgs.legacyPackages.${system}.runCommand "router-schema-fresh"
              { nativeBuildInputs = [ nixpkgs.legacyPackages.${system}.jq ]; }
              ''
                if diff <(jq -S . ${self.packages.${system}.settingsSchema-router}) \
                        <(jq -S . ${./pkgs/cockpit-router/src/router-settings.schema.json}); then
                  touch "$out"
                else
                  echo "router-settings.schema.json is stale vs router.* options — regenerate it." >&2
                  exit 1
                fi
              '';
        }
      );

      # ── Settings loader ──────────────────────────────────────────────────────
      # How a router's host flake reads router-settings.json: settings-format
      # migrations are applied on the way in (see lib/settings.nix).
      lib = import ./lib/settings.nix { inherit lib; };

      # ── Overlay ──────────────────────────────────────────────────────────────
      # Adds the router's from-source packages to nixpkgs, closing over the flake
      # inputs for their sources (so they are tracked in flake.lock, not pinned by
      # hardcoded hashes). The router NixOS module applies this overlay, so the
      # sub-modules can build them via `pkgs.router-dns-tools` etc.
      #
      # technitium-dns-server and technitium-dns-server-library deliberately
      # REPLACE the nixpkgs packages of the same name: the router runs the
      # Technitium release its own inputs name, not whichever one nixpkgs
      # carries. Because the replacement happens in the overlay, everything
      # built from it — the apps, router-dns-tools, the module's default
      # package — links one consistent server/library pair.
      overlays.router = final: _prev: {
        technitium-dns-server-library = final.callPackage ./pkgs/technitium-library/package.nix {
          technitiumLibrarySrc = inputs.technitium-library;
          inherit technitiumVersion;
        };
        technitium-dns-server = final.callPackage ./pkgs/technitium-dns-server/package.nix {
          technitiumSrc = inputs.technitium-dns;
          inherit technitiumVersion;
        };
        technitium-dns-apps = final.callPackage ./pkgs/technitium-apps/package.nix {
          technitiumSrc = inputs.technitium-dns;
          inherit technitiumVersion;
        };
        router-dns-tools = final.callPackage ./pkgs/router-dns-tools/package.nix {
          technitiumApps = final.technitium-dns-apps;
        };
        suricata-update-preflight = final.callPackage ./pkgs/suricata-update-preflight/package.nix { };
        router-proxy = final.callPackage ./pkgs/router-proxy/package.nix { };
      };

      # ── Developer Shell ──────────────────────────────────────────────────────
      # Installs the pre-commit hooks, nixfmt, and the `update-deps` helper.
      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};

          # `update-deps` — refresh the external dependency pins in one command:
          #   1. move the Technitium inputs to the latest upstream release —
          #      DnsServer `vX.Y.Z` and TechnitiumLibrary `dns-server-vX.Y.Z`
          #      together, which is the one thing a flake cannot do for itself;
          #   2. update all flake inputs (nixpkgs, …);
          #   3. check the two Technitium refs really are one release
          #      (checks.technitium-version);
          #   4. regenerate the NuGet locks of the three packages compiled from
          #      those sources: technitium-library, technitium-dns-server and
          #      technitium-dns-apps. The locks are GENERATED to satisfy the
          #      restore of whatever source the inputs now hold, so they have to
          #      be refreshed whenever the release moves.
          #
          # `--keep-technitium` is for finishing a bump that is already half
          # made — Dependabot opens one pull request per input, so it moves
          # `technitium-dns` and leaves the library behind. It keeps the release
          # the DnsServer ref names, moves the library ref to match, refreshes
          # only the two Technitium inputs (not nixpkgs and the rest), and
          # regenerates the locks.
          update-deps = pkgs.writeShellApplication {
            name = "update-deps";
            runtimeInputs = with pkgs; [
              coreutils
              git
              gnused
              jq
            ];
            text = ''
              root=$(git rev-parse --show-toplevel)
              cd "$root" || exit 1

              keep=false
              case "''${1:-}" in
                "") ;;
                --keep-technitium) keep=true ;;
                *) echo "usage: update-deps [--keep-technitium]" >&2; exit 2 ;;
              esac

              if $keep; then
                # The server ref is the one that wins.
                release=$(sed -n 's|.*github:TechnitiumSoftware/DnsServer/v\([0-9.]*\)".*|\1|p' flake.nix | head -n 1)
                if [ -z "$release" ]; then
                  echo "no DnsServer ref found in flake.nix" >&2
                  exit 1
                fi
                echo "==> Keeping Technitium at v$release (the DnsServer ref)"
              else
                echo "==> Latest Technitium release"
                # Plain MAJOR.MINOR[.PATCH] release tags only, newest by version.
                release=$(git ls-remote --tags --refs https://github.com/TechnitiumSoftware/DnsServer 'v*' \
                  | sed -n 's|.*refs/tags/v\([0-9][0-9]*\.[0-9][0-9]*\(\.[0-9][0-9]*\)\{0,1\}\)$|\1|p' \
                  | sort -V | tail -n 1)
                if [ -z "$release" ]; then
                  echo "    could not determine the latest DnsServer release" >&2
                  exit 1
                fi
                echo "    v$release"
              fi

              # The library is tagged per server release; refuse to move the
              # refs to one it does not have.
              git ls-remote --exit-code --tags --refs \
                https://github.com/TechnitiumSoftware/TechnitiumLibrary "dns-server-v$release" >/dev/null \
                || { echo "    TechnitiumLibrary has no dns-server-v$release tag" >&2; exit 1; }
              sed -i -E \
                -e "s|(github:TechnitiumSoftware/DnsServer/)v[0-9.]+|\1v$release|" \
                -e "s|(github:TechnitiumSoftware/TechnitiumLibrary/dns-server-)v[0-9.]+|\1v$release|" \
                flake.nix

              echo
              if $keep; then
                echo "==> Updating the Technitium inputs..."
                nix flake update technitium-dns technitium-library
              else
                echo "==> Updating flake inputs (nix flake update)..."
                nix flake update
              fi

              echo
              # Delegates to checks.technitium-version rather than repeating the
              # comparison here: this script and CI must not be able to disagree
              # about whether the pair of refs is one release. Non-fatal — the
              # regenerate step below is still useful while you fix the refs.
              echo "==> Technitium source inputs check"
              nix build --no-link -L ".#checks.${system}.technitium-version" \
                && echo "    OK: the server and library refs are one release." \
                || echo "    (see above; fix the refs in flake.nix, then re-run with --keep-technitium)"

              for pkg in technitium-library:technitium-dns-server-library \
                         technitium-dns-server:technitium-dns-server \
                         technitium-apps:technitium-dns-apps; do
                dir=''${pkg%%:*}
                attr=''${pkg##*:}
                echo
                echo "==> Regenerating pkgs/$dir/nuget-deps.json..."
                fetchDeps=$(nix build --no-link --print-out-paths \
                  ".#packages.${system}.$attr.fetch-deps")
                "$fetchDeps" "$root/pkgs/$dir/nuget-deps.json"
              done

              echo
              echo "==> Done. Review with:"
              echo "    git diff -- flake.nix flake.lock pkgs/*/nuget-deps.json"
              echo "    and re-run: nix build .#checks.${system}.technitium-server .#checks.${system}.technitium-vm"
            '';
          };
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              nixd
              nixfmt
              prek
              update-deps
            ];
            inherit (self.checks.${system}.pre-commit) shellHook;
          };

          # ── Cockpit plugin shell ────────────────────────────────────────────
          #   cd pkgs/cockpit-router && nix develop ../..#cockpit-router
          #
          # The closest thing npm has to a Nix-managed virtualenv, and it closes
          # the gap that made `npm run build` fail from a clean checkout: BOTH
          # halves of the plugin's resolution now come from this flake's pins.
          #
          #   • node_modules — importNpmLock.buildNodeModules resolves it from
          #     package-lock.json, the same file the derivation's `npmDeps` uses,
          #     and linkNodeModulesHook symlinks it in on shell entry.
          #   • pkg/lib — Cockpit's own shared library, symlinked from
          #     pkgs.cockpit.src, which is the same package services.cockpit
          #     deploys. It is a resolution root (build.js `nodePaths`), not an
          #     npm dependency, because its imports are bare specifiers that
          #     resolve to plain files: `journal` -> journal.js.
          #
          # node_modules is a read-only store path here, so dependency bumps
          # (`npm run upgrade`) need a plain `npm install` outside this shell, or
          # `dontLinkNodeModules=1 nix develop ../..#cockpit-router`.
          cockpit-router = pkgs.mkShell {
            packages = [
              pkgs.nodejs
              pkgs.importNpmLock.hooks.linkNodeModulesHook
            ];
            npmDeps = pkgs.importNpmLock.buildNodeModules {
              npmRoot = ./pkgs/cockpit-router;
              inherit (pkgs) nodejs;
            };
            # Runs after linkNodeModulesHook has linked node_modules into $PWD.
            postShellHook = ''
              if [ ! -f package.json ] || [ ! -d src ]; then
                echo "cockpit-router shell: run this from pkgs/cockpit-router." >&2
              else
                mkdir -p pkg
                ln -sfn ${pkgs.cockpit.src}/pkg/lib pkg/lib
                echo "cockpit-router: node_modules + pkg/lib (cockpit ${pkgs.cockpit.version}) linked from Nix."
              fi
            '';
          };
        }
      );

      # ── Packages ─────────────────────────────────────────────────────────────
      # The in-repo Cockpit plugin (router views), exposed for standalone
      # `nix build .#cockpit-router` and tests. The router module builds the
      # same derivation via callPackage and installs it through
      # services.cockpit.plugins.
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          routerPkgs = pkgs.extend self.overlays.router;
        in
        {
          cockpit-router = pkgs.callPackage ./pkgs/cockpit-router/package.nix { };
          inherit (routerPkgs)
            technitium-dns-server
            technitium-dns-server-library
            technitium-dns-apps
            router-dns-tools
            suricata-update-preflight
            router-proxy
            ;
        }
        # Merge the installer artifacts on x86_64 (installerIso, guidedIso,
        # settingsSchema, …) plus the FLAT schema the Cockpit UI validates
        # against. Regenerate the committed copy after changing router options:
        #   nix build .#packages.x86_64-linux.settingsSchema-router \
        #     && jq -S . result > pkgs/cockpit-router/src/router-settings.schema.json
        // lib.optionalAttrs (system == "x86_64-linux") (
          ih.packages.x86_64-linux
          // {
            settingsSchema-router = pkgs.writeText "router-settings.schema.json" (
              builtins.toJSON flatRouterSchema
            );
          }
        )
      );

      # The `install` system + configure/install/deploy/wizard apps.
      #
      # `installTemplate` — the router modules evaluated with NO settings — is
      # dropped: mkProject exports it unconditionally, but it is only ever read
      # through a guided ISO's manifest (mk-project.nix `hostAttr`,
      # scripts/guided-install.sh), and `guided = false` above means nothing
      # builds one. Left in, it is a nixosConfiguration that cannot evaluate —
      # a settings-free router trips network.nix's "no port exists to carry
      # traffic" assertion — so `nix flake check` fails on an output no consumer
      # has.
      nixosConfigurations = builtins.removeAttrs ih.nixosConfigurations [ "installTemplate" ];
      apps = ih.apps;

      # ── Installer scripts ────────────────────────────────────────────────────
      # The ISO workflow is two repo-relative scripts run directly from a checkout
      # (they read/write local/flake.nix beside themselves, so they are not
      # packaged as `nix run` targets):
      #   ./local/generate-config.sh   — interactively writes local/flake.nix
      #   ./local/build-iso.sh         — builds the installer ISO from it

      # ════════════════════════════════════════════════════════════════════════
      #  ROUTER MODULE
      #
      #  The core of the flake: declares all `router.*` options and maps them to
      #  NixOS config (systemd-networkd, nftables, Technitium DNS, WireGuard,
      #  Suricata, Cockpit, etc.). It is composed from focused sub-modules under
      #  ./modules, each aligned with a Cockpit UI domain:
      #    • topology.nix          — shared derived values (interface names,
      #                              CIDRs, the VLAN/port model) exposed to the
      #                              others via the internal `router._internal`.
      #    • network.nix           — systemd-networkd interfaces/bridges/VLAN/WG.
      #    • tailscale.nix         — Tailscale / Headscale node (subnet router,
      #                              exit node) and its login.
      #    • threat-protection.nix — Suricata IPS.
      #    • hosts.nix             — device registry, groups, DHCP reservations.
      #    • access-policies.nix   — named filtering policies + assignments.
      #    • dns-technitium.nix    — Technitium DNS engine provisioning + Avahi.
      #    • directory-sync.nix    — SSSD (LDAP/AD) user+group resolution.
      #    • reporting.nix         — router-logd query-log store + PDF reports.
      #    • firewall.nix          — nftables ruleset, NAT, port-forwards, UPnP.
      #    • ddns.nix              — Cloudflare dynamic DNS for the router and
      #                              for hosts with a public name.
      #    • acme.nix              — ACME account settings (security.acme).
      #    • cockpit-cert.nix      — the router's own name (router.fqdn) and
      #                              Cockpit's Let's Encrypt certificate for it.
      #    • reverse-proxy.nix     — hostname-routing HTTP(S) proxy
      #                              (router-proxy) + its certificates.
      #    • cloudflare-tunnel.nix — router-managed Cloudflare Tunnel
      #                              (cloudflared) + its DNS records.
      #    • wireless.nix          — podman substrate + `router.wireless.*`
      #                              options shared by the two controllers.
      #    • wireless-unifi.nix    — UniFi Network Application + MongoDB +
      #                              DHCP option 43 adoption.
      #    • wireless-openwisp.nix — OpenWISP core stack + PostgreSQL/Redis.
      #    • system.nix            — boot/disko, kernel, packages, hardening,
      #                              Cockpit, maintenance, effective.json.
      # ════════════════════════════════════════════════════════════════════════
      nixosModules.router = {
        imports = [
          inputs.disko.nixosModules.disko
          ./modules/topology.nix
          ./modules/network.nix
          ./modules/tailscale.nix
          ./modules/hosts.nix
          ./modules/threat-protection.nix
          ./modules/access-policies.nix
          ./modules/dns-technitium.nix
          ./modules/directory-sync.nix
          ./modules/reporting.nix
          ./modules/firewall.nix
          ./modules/ddns.nix
          ./modules/acme.nix
          ./modules/cockpit-cert.nix
          ./modules/reverse-proxy.nix
          ./modules/cloudflare-tunnel.nix
          ./modules/wireless.nix
          ./modules/wireless-unifi.nix
          ./modules/wireless-openwisp.nix
          ./modules/system.nix
        ];
        # Hand the overlay (which closes over the technitium-dns flake
        # inputs) to the sub-modules as a module arg. dns-technitium.nix applies
        # it locally with `pkgs.extend` rather than via `nixpkgs.overlays`, which
        # would conflict with test harnesses / consumers that supply
        # `nixpkgs.pkgs` (making nixpkgs.overlays read-only).
        _module.args.routerOverlay = self.overlays.router;
      };
    };

}
