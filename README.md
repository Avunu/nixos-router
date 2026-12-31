# NixOS-powered Router Appliance

A NixOS module that turns a multi-NIC machine into a small business router, using Cockpit as the web UI for management.

**Documentation: https://docs.avunu.net/nixos-router/docs/**

## Features

-   WAN over DHCP with IPv6 prefix delegation, LAN and guest networks, and VLANs
-   nftables firewall with NAT and DNS hijacking
-   Port forwards to registered hosts over IPv4 and IPv6, plus optional UPnP
-   Hostname-based HTTP(S) routing: a Pingora reverse proxy with Let's Encrypt certificates, or a router-managed Cloudflare Tunnel
-   Technitium DNS with per-group filtering policies
-   Cloudflare dynamic DNS
-   WireGuard VPN
-   Tailscale or Headscale node: subnet router and exit node
-   Suricata IPS, optional
-   UniFi or OpenWISP wireless controllers, optional
-   A Cockpit web UI for all of the above

## How it works

A router is a small host flake in `/etc/nixos`, plus a `router-settings.json` file that holds the router's configuration. Cockpit edits that file, and a rebuild applies it. `local/flake.nix` is the host flake template:

```nix
router = nixpkgs.lib.nixosSystem {
  modules = [
    nixos-router.nixosModules.router
    (nixos-router.lib.settingsModule ./router-settings.json)
  ];
};
# Named after the hostName in router-settings.json, plus a `default` alias.
nixosConfigurations = {
  ${router.config.networking.hostName} = router;
  default = router;
};
```

Always load the settings through `nixos-router.lib`. It upgrades settings written for older versions, so an upgrade never fails on them. See [The settings file](https://docs.avunu.net/nixos-router/docs/start/settings-file/).

## Install

-   **Network install:** edit `local/flake.nix` and `local/router-settings.json`, then run `local/deploy.sh <fqdn> <ip>`. It installs over SSH with nixos-anywhere, and copies the flake, its lock and the settings file into the router's `/etc/nixos`.
-   **Installer image:** run `nix run` for the installer wizard, or `nix build .#installerIso`. The `configure`, `install` and `deploy` apps are also available individually. These come from [nixos-install-helper](https://github.com/Avunu/nixos-install-helper).

See [Install a router](https://docs.avunu.net/nixos-router/docs/start/install/) for both paths, including what to change in the example settings first.

## Manage

-   **Web UI:** Cockpit at `https://<router>:9090`, reachable from the LAN and over WireGuard. Edit settings there, then press **Apply**.
-   **Upgrade:** `system-upgrade` on the router. Upgrades also run nightly.

## Binary cache

Routers download their router-specific packages from [nixos-router.cachix.org](https://nixos-router.cachix.org) instead of compiling them. These are the Technitium DNS apps, `router-dns-tools`, the Cockpit plugin bundle and the NixOS system derivations. CI builds them from the release's `flake.lock` and pushes whatever cache.nixos.org doesn't have. The release gate in `.github/workflows/release.yml` does this before `main` moves to a release. Pull requests and `develop` runs build but never publish. The router module adds the substituter, and `flake.nix` declares it in `nixConfig` for deploys and development machines.

A router only hits the cache when its nixpkgs is the rev CI built, so the host flake takes nixpkgs from nixos-router rather than tracking nixos-unstable itself, and it follows the `main` branch:

```nix
inputs = {
  nixos-router.url = "github:Avunu/nixos-router/main";
  nixpkgs.follows = "nixos-router/nixpkgs";
};
```

Routers installed before this change still have `nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable"` and `nixos-router.inputs.nixpkgs.follows = "nixpkgs"`. Change `/etc/nixos/flake.nix` to the block above once, then run `system-upgrade`. The `/main` matters on its own: without it, a router follows the default branch, `develop`, where unreleased changes land.

CI publishes with the `CACHIX_AUTH_TOKEN` secret. Add it under Actions secrets only. Only the release gate publishes, and never from a pull request, so the token must not go in the Dependabot secret store; `.github/workflows/checks.yml` explains why.

## Develop

```sh
nix develop                              # nixfmt, pre-commit hooks
nix build .#checks.x86_64-linux.<name>   # e.g. port-forwards-eval, settings-loader
nix flake check                          # everything, including the VM tests
```

The Cockpit plugin lives in `pkgs/cockpit-router`. Run `nix develop ../..#cockpit-router` inside it, then `npm run check`.

The documentation is the Markdown in `docs/`. To build it as the shared documentation site does, and check it before you push, see [Working on these docs](docs/develop/README.md#working-on-these-docs).

## Docs

The guides are published at https://docs.avunu.net/nixos-router/docs/. Their source is [docs/](docs/): Markdown, one file per page, with a folder and a `README.md` for each section. [docs.avunu.net](https://docs.avunu.net) is one site for all of Avunu's open-source projects, built by [Avunu/site-docs](https://github.com/Avunu/site-docs) from each project's `docs/` folder. It picks up the project's latest release, so a docs change goes live with the next release.

-   [Install a router](https://docs.avunu.net/nixos-router/docs/start/install/)
-   [Access policies](https://docs.avunu.net/nixos-router/docs/access-policies/): DNS filtering, the block page, directory groups, reports
-   [Threat protection](https://docs.avunu.net/nixos-router/docs/threat-protection/): Suricata IDS and IPS
-   [Dynamic DNS](https://docs.avunu.net/nixos-router/docs/dynamic-dns/)
-   [Ingress](https://docs.avunu.net/nixos-router/docs/ingress/): port forwards, reverse proxy, Cloudflare Tunnel
-   [WireGuard](https://docs.avunu.net/nixos-router/docs/wireguard/), including [site-to-site VPN](https://docs.avunu.net/nixos-router/docs/wireguard/site-to-site/)
-   [Settings format & migrations](https://docs.avunu.net/nixos-router/docs/start/settings-file/)

Upstream reference material kept for development (disko-install, Cockpit packaging, systemd.networkd directives, NixOS option lists) lives in [reference/upstream/](reference/upstream/).
