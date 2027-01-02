# NixOS VM test — the router on a real tailnet, with Headscale as its control
# server.
#
# tests/tailscale-eval.nix pins the generated flags, rules and login decisions;
# this proves they add up to a working subnet router and exit node:
#
#   • the router logs in from the key file, waiting for the key without a failed
#     unit until it is there, and needs it only once;
#   • an advertised subnet is unreachable until it is approved, and then works
#     both ways: tailnet device → LAN host, and LAN host → tailnet device, each
#     seeing the other's own address (tailscaled's NAT rules are off);
#   • peers connect directly to the router's UDP 41641, not through a relay;
#   • a tailnet device reaches the internet through the exit node, masqueraded
#     behind the WAN address over IPv4 and IPv6;
#   • all of it survives a firewall reload and a tailscaled restart.
#
# The control node stands in for the internet: Headscale with its embedded DERP
# relay behind nginx (as in nixpkgs' own headscale test), plus an address only
# the router has a route to, which the client can reach through the exit node
# alone.
{
  pkgs,
  routerModule,
  baseSettings,
}:
let
  controlName = "control.test";
  controlUrl = "https://${controlName}";
  keyFile = "/etc/router/secrets/tailscale-auth.key";

  tlsCert = pkgs.runCommand "control-cert" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
      -out cert.pem -keyout key.pem \
      -subj '/CN=${controlName}' -addext "subjectAltName=DNS:${controlName}"
    mkdir -p $out
    cp cert.pem key.pem $out
  '';

  # What every node needs to talk to the control server.
  tailnetNode = {
    networking.hosts."203.0.113.2" = [ controlName ];
    security.pki.certificateFiles = [ "${tlsCert}/cert.pem" ];
  };

  # A node on the WAN segment that is not the router.
  wanNode =
    { v4, v6 }:
    { lib, ... }:
    {
      virtualisation.vlans = [ 1 ];
      networking.useDHCP = false;
      networking.interfaces.eth1 = {
        ipv4.addresses = lib.mkForce v4;
        ipv6.addresses = lib.mkForce v6;
      };
      networking.firewall.enable = false;
      environment.systemPackages = [
        pkgs.curl
        pkgs.python3
      ];
    };
  address = address: prefixLength: { inherit address prefixLength; };
in
pkgs.testers.runNixOSTest {
  name = "router-tailscale";

  nodes.router =
    { lib, ... }:
    {
      imports = [
        routerModule
        tailnetNode
      ];

      config = lib.mkMerge [
        { router = lib.mkDefault baseSettings; }

        {
          router.wan.interface = "eth1";
          router.wan.vlan = null;
          router.lan.interfaces = [ "eth2" ];
          router.lan.vlan = null;
          router.lan.taggedInterfaces = [ ];
          router.trunkInterfaces = [ ];
          router.guest.enable = false;
          # Keep the VM light: no Technitium/dotnet closure, no IPS.
          router.dns.technitium.enable = false;
          router.suricata.enable = false;
          router.cockpit.enable = false;

          router.tailscale = {
            enable = true;
            loginServer = controlUrl;
            authKeyFile = keyFile;
            hostname = "router";
            advertiseRoutes = [ "10.48.4.0/24" ];
            advertiseExitNode = true;
          };
        }

        {
          disko.enableConfig = lib.mkForce false;
          boot.loader.systemd-boot.enable = lib.mkForce false;
          boot.loader.grub.enable = lib.mkForce false;

          systemd.network.networks."10-wan" = {
            address = [
              "203.0.113.1/24"
              "2001:db8:ffff::1/64"
            ];
            # The "internet" behind the control node.
            routes = [
              {
                Destination = "198.51.100.1/32";
                Gateway = "203.0.113.2";
              }
              {
                Destination = "2001:db8:5::1/128";
                Gateway = "2001:db8:ffff::2";
              }
            ];
          };

          virtualisation = {
            vlans = [
              1
              2
            ]; # eth1 = WAN, eth2 = LAN
            memorySize = 1536;
          };
          environment.systemPackages = [
            pkgs.curl
            pkgs.iproute2
            pkgs.jq
            pkgs.python3
          ];
        }
      ];
    };

  nodes.control = {
    imports = [
      tailnetNode
      (wanNode {
        v4 = [
          (address "203.0.113.2" 24)
          (address "198.51.100.1" 32)
        ];
        v6 = [
          (address "2001:db8:ffff::2" 64)
          (address "2001:db8:5::1" 128)
        ];
      })
    ];
    services.headscale = {
      enable = true;
      port = 8080;
      settings = {
        server_url = controlUrl;
        derp = {
          server = {
            enabled = true;
            region_id = 999;
            stun_listen_addr = "0.0.0.0:3478";
          };
          urls = [ ];
        };
        dns = {
          base_domain = "tailnet";
          override_local_dns = false;
        };
      };
    };
    services.nginx = {
      enable = true;
      virtualHosts.${controlName} = {
        addSSL = true;
        sslCertificate = "${tlsCert}/cert.pem";
        sslCertificateKey = "${tlsCert}/key.pem";
        locations."/" = {
          proxyPass = "http://127.0.0.1:8080";
          proxyWebsockets = true;
        };
      };
    };
    environment.systemPackages = [ pkgs.headscale ];
  };

  nodes.client = {
    imports = [
      tailnetNode
      (wanNode {
        v4 = [ (address "203.0.113.3" 24) ];
        v6 = [ (address "2001:db8:ffff::3" 64) ];
      })
    ];
    services.tailscale.enable = true;
  };

  testScript = ''
    import json

    KEY_FILE = "${keyFile}"

    start_all()
    control.wait_for_unit("headscale.service")
    control.wait_for_unit("nginx.service")
    control.wait_for_open_port(443)
    router.wait_for_unit("multi-user.target")
    client.wait_for_unit("tailscaled.service")
    router.wait_until_succeeds("ip -4 addr show br-lan | grep -qw 10.48.4.1", timeout=60)

    # A LAN host: a netns wired into br-lan, so its traffic is forwarded.
    router.succeed("ip netns add lanhost")
    router.succeed("ip link add lanhost-c type veth peer name lanhost-br")
    router.succeed("ip link set lanhost-br master br-lan up")
    router.succeed("ip link set lanhost-c netns lanhost")
    router.succeed("ip -n lanhost link set lo up")
    router.succeed("ip -n lanhost addr add 10.48.4.50/24 dev lanhost-c")
    router.succeed("ip -n lanhost link set lanhost-c up")
    router.succeed("ip -n lanhost route add default via 10.48.4.1")

    # Web servers that log who asked: on the LAN host, the client and the
    # "internet".
    serve = "python3 -u -m http.server 8000 --bind :: >/tmp/http.log 2>&1 &"
    router.succeed(f"ip netns exec lanhost {serve}")
    client.succeed(serve)
    control.succeed(serve)

    LAN_HOST = "http://10.48.4.50:8000/"

    def wait_running(machine):
        machine.wait_until_succeeds(
            "tailscale status --json | grep -q '\"BackendState\": \"Running\"'", timeout=120
        )

    def tailnet_ip(machine, family):
        return machine.succeed(f"tailscale ip -{family}").strip()

    with subtest("without its key the router waits, and no unit fails"):
        router.wait_until_succeeds(
            "systemctl show -P StatusText router-tailscale | grep -q 'there is no auth key'",
            timeout=90,
        )
        router.succeed("systemctl is-active router-tailscale.service")

    # Single-use keys, which is what the control server hands out by default.
    control.succeed("headscale users create test")

    def auth_key():
        return control.succeed("headscale preauthkeys -u 1 create").strip()

    with subtest("the router logs in from the key file"):
        key = auth_key()
        router.succeed(f"install -d -m700 $(dirname {KEY_FILE})")
        router.succeed(f"(umask 077; echo '{key}' > {KEY_FILE})")
        router.succeed("systemctl restart router-tailscale.service")
        wait_running(router)
        router.wait_until_succeeds(
            "systemctl show -P SubState router-tailscale | grep -qx exited", timeout=120
        )
        # The reason it waited is gone, and Cockpit has nothing stale to show later.
        router.succeed('test -z "$(systemctl show -P StatusText router-tailscale)"')
        router.fail(f"journalctl --no-pager | grep -F '{key}'")

    client.succeed(
        "tailscale up --login-server=${controlUrl} --hostname=client --accept-routes "
        f"--timeout=60s --auth-key={auth_key()}"
    )
    wait_running(client)
    client.wait_until_succeeds("tailscale ping -c 5 router", timeout=60)

    with subtest("peers connect to the router's WAN port directly"):
        client.wait_until_succeeds(
            "tailscale ping -c 10 router | grep -E 'via (203\\.0\\.113\\.1|\\[2001:db8:ffff::1\\]):41641'",
            timeout=90,
        )

    with subtest("an advertised subnet stays closed until it is approved"):
        client.fail(f"curl -sf --max-time 5 -o /dev/null {LAN_HOST}")
        nodes = json.loads(control.succeed("headscale nodes list -o json"))
        router_id = next(n["id"] for n in nodes if n["name"] == "router")
        control.succeed(
            f"headscale nodes approve-routes --identifier {router_id} "
            "--routes 10.48.4.0/24,0.0.0.0/0,::/0"
        )

    def subnet_works(why):
        client.wait_until_succeeds(f"curl -sf --max-time 5 -o /dev/null {LAN_HOST}", timeout=90)
        print(f"tailnet -> LAN works {why}")

    with subtest("tailnet device and LAN host reach each other, by their own addresses"):
        client_v4 = tailnet_ip(client, 4)
        subnet_works("once approved")
        router.succeed(f"grep -qF '{client_v4}' /tmp/http.log")
        router.wait_until_succeeds(
            f"ip netns exec lanhost curl -sf --max-time 5 -o /dev/null http://{client_v4}:8000/",
            timeout=60,
        )
        client.succeed("grep -qF '10.48.4.50' /tmp/http.log")

    with subtest("the router itself answers on the tailnet"):
        client.succeed(f"ping -c 3 -W 2 {tailnet_ip(router, 4)}")

    with subtest("it all survives a firewall reload and a tailscaled restart"):
        router.succeed("systemctl reload nftables.service")
        subnet_works("after a firewall reload")
        # Logged in for good: the spent key is not needed again.
        router.succeed(f"rm {KEY_FILE}")
        router.succeed("systemctl restart tailscaled.service router-tailscale.service")
        wait_running(router)
        subnet_works("after a tailscaled restart, without the key")
        router.wait_until_succeeds(
            "systemctl show -P SubState router-tailscale | grep -qx exited", timeout=120
        )

    with subtest("a tailnet device reaches the internet through the exit node"):
        for url in ("http://198.51.100.1:8000/", "http://[2001:db8:5::1]:8000/"):
            client.fail(f"curl -gsf --max-time 5 -o /dev/null '{url}'")
        client.wait_until_succeeds(
            f"tailscale set --exit-node={tailnet_ip(router, 4)}", timeout=60
        )
        for url, source in (
            ("http://198.51.100.1:8000/", "203.0.113.1"),
            ("http://[2001:db8:5::1]:8000/", "2001:db8:ffff::1"),
        ):
            client.wait_until_succeeds(f"curl -gsf --max-time 5 -o /dev/null '{url}'", timeout=60)
            # Behind the router's own WAN address, not the tailnet's.
            control.succeed(f"grep -qE '(^|:ffff:){source} ' /tmp/http.log")
  '';
}
