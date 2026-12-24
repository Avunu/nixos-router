# NixOS VM test: when `router-rebuild update` rebuilds, and when it may skip.
#
# It skips when the lock holds what this router last switched to. The test that
# looks right, "did `nix flake update` move the lock just now", loses a failed
# update: the lock has already moved, so the retry finds nothing new and reports
# "Already up to date" on a router that never got the update.
#
# nixos-rebuild is a stand-in that notes how it was called and fails on demand;
# the flake, its input and `nix flake update` are real.
{
  pkgs,
  routerModule,
  baseSettings,
}:
let
  fakeRebuild = pkgs.writeShellScriptBin "nixos-rebuild" ''
    echo "$*" >>/run/rebuilds
    if [ -e /run/rebuild-fails ]; then
      echo "stand-in: build failed" >&2
      exit 1
    fi
  '';
in
pkgs.testers.runNixOSTest {
  name = "router-rebuild";

  nodes.router =
    { lib, ... }:
    {
      imports = [ routerModule ];

      config = lib.mkMerge [
        { router = lib.mkDefault baseSettings; }
        {
          router.wan.interface = "eth1";
          router.lan.interfaces = [ "eth2" ];
          router.lan.vlan = null;
          router.lan.taggedInterfaces = [ ];
          router.guest.enable = false;
          router.dns.technitium.enable = false;
          router.cockpit.enable = false;
          router.suricata.enable = false;
        }
        {
          disko.enableConfig = lib.mkForce false;
          boot.loader.systemd-boot.enable = lib.mkForce false;
          boot.loader.grub.enable = lib.mkForce false;

          system.build.nixos-rebuild = lib.mkForce fakeRebuild;
          # Its check for a new kernel reads the system profile, which a VM lacks.
          system.autoUpgrade.allowReboot = false;
          # Started by hand below, never by the clock.
          systemd.timers.nixos-upgrade.enable = lib.mkForce false;
          # The registry is on the internet.
          nix.settings.flake-registry = "";
          nix.settings.substituters = lib.mkForce [ ];

          virtualisation.vlans = [
            1
            2
          ];
          virtualisation.memorySize = 1536;
        }
      ];
    };

  testScript = ''
    import json

    def rebuilds():
        return int(router.succeed("cat /run/rebuilds 2>/dev/null | wc -l"))

    def note():
        return json.loads(router.succeed("cat /run/cockpit-router/rebuild.json")).get("note")

    def publish(version):
        """A new version of the flake's input."""
        router.succeed(f"echo {version} > /srv/input/version")

    router.wait_for_unit("multi-user.target")
    router.succeed(
        "mkdir -p /srv/input /etc/nixos",
        "echo '{ outputs = _: { }; }' > /srv/input/flake.nix",
        "echo '{ inputs.x.url = \"path:/srv/input\"; outputs = _: { }; }' > /etc/nixos/flake.nix",
    )
    publish(1)

    with subtest("an update rebuilds"):
        router.succeed("router-rebuild update")
        assert rebuilds() == 1

    with subtest("nothing new: no rebuild"):
        router.succeed("router-rebuild update")
        assert rebuilds() == 1
        assert note() == "unchanged", note()

    with subtest("a failed update is tried again"):
        publish(2)
        router.succeed("touch /run/rebuild-fails")
        router.fail("router-rebuild update")
        assert rebuilds() == 2
        router.fail("router-rebuild update")
        assert rebuilds() == 3, "the retry skipped the rebuild"
        router.succeed("rm /run/rebuild-fails")
        router.succeed("router-rebuild update")
        assert rebuilds() == 4
        router.succeed("router-rebuild update")
        assert rebuilds() == 4

    with subtest("checking the configuration is not applying it"):
        publish(3)
        router.succeed("nix flake update --flake /etc/nixos")
        router.succeed("router-rebuild check")
        assert rebuilds() == 5
        router.succeed("router-rebuild update")
        assert rebuilds() == 6

    with subtest("applying the settings applies the lock too"):
        publish(4)
        router.succeed("nix flake update --flake /etc/nixos")
        router.succeed("router-rebuild apply")
        assert rebuilds() == 7
        router.succeed("router-rebuild update")
        assert rebuilds() == 7

    with subtest("a rollback stays until there is an update"):
        router.succeed("router-rebuild rollback")
        assert rebuilds() == 8
        router.succeed("router-rebuild update")
        assert rebuilds() == 8

    with subtest("the nightly upgrade counts, unless it failed"):
        publish(5)
        router.succeed("touch /run/rebuild-fails")
        router.fail("systemctl start nixos-upgrade.service")
        router.succeed("rm /run/rebuild-fails")
        failed = rebuilds()
        router.succeed("router-rebuild update")
        assert rebuilds() == failed + 1, "the nightly failure was taken for a success"
        publish(6)
        router.succeed("systemctl start nixos-upgrade.service")
        nightly = rebuilds()
        router.succeed("router-rebuild update")
        assert rebuilds() == nightly
  '';
}
