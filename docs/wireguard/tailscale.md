---
title: Tailscale and Headscale
description: Join the router to a Tailscale or self-hosted Headscale network as a subnet router and exit node, from Network → Tailscale.
order: 4
code:
  - modules/tailscale.nix
  - modules/firewall.nix
  - modules/topology.nix
  - pkgs/cockpit-router/src/tailscale-tab.tsx
  - pkgs/cockpit-router/src/tailscale.ts
  - pkgs/cockpit-router/src/ingress-widgets.tsx
  - tests/tailscale.nix
  - tests/tailscale-eval.nix
---

# Tailscale and Headscale

The router can join a Tailscale network, called a **tailnet**, as an always-on node. As a **subnet router** it lets your laptops and phones reach the LAN from anywhere. As an **exit node** it also carries their internet traffic. The tailnet can be run by Tailscale's own service or by [Headscale](https://headscale.net), a control server you host yourself. You set it up in Cockpit under **Network → Tailscale**.

## Tailscale or a WireGuard tunnel

Tailscale is built on WireGuard, and both can run on the router at the same time. Choose by who manages the devices:

- **A plain [WireGuard tunnel](README.md)** depends on nothing but the two ends. You exchange keys and addresses by hand, and one end needs a reachable address. It suits a link between two sites, or a few devices.
- **Tailscale** has a control server that hands out keys and addresses, applies access rules and lets devices behind NAT find each other. It suits many roaming devices, or a router that has no public address itself.

## Set it up

You need a tailnet and a **pre-auth key** for the router:

- **Tailscale:** in the admin console, create an auth key under **Settings → Keys**.
- **Headscale:** run `headscale preauthkeys create` for the user the router should belong to.

A single-use key is enough. The router needs it once; see [When the auth key is used](#when-the-auth-key-is-used).

1. In Cockpit, open **Network → Tailscale** and turn on **Enable Tailscale**.
2. **Login server:** the address of your Headscale server, such as `https://headscale.example.com`. Leave it empty for Tailscale's own service.
3. **Auth key file:** click **Set auth key…**, paste the key and click **Save key**. The key is written to `/etc/router/secrets/tailscale-auth.key` on the router, readable by root only. The settings file holds only the path.
4. **Name in the tailnet:** leave it empty to use the router's host name.
5. **Tags:** optional. Tags the router asks for when it logs in, such as `tag:subnet-router`. The control server's policy has to allow them.
6. **Advertised routes:** add the LAN's subnet, such as `192.168.1.0/24`, so tailnet devices can reach it.
7. Turn on **Offer as exit node** if devices should be able to send all their internet traffic through the router.
8. **Accept routes:** turn it on if the router and the LAN should reach subnets that other tailnet devices advertise. Read [Limits](#limits) first.
9. Choose **Save and apply** from the **Save** menu. **Tailnet status** at the bottom of the tab changes to **Connected**.
10. [Approve the routes](#approve-the-routes) on the control server.

### Approve the routes

Advertising a route only offers it. Nothing can use it until it is approved on the control server, and the tab lists what is still missing as "Advertised, but not approved on the control server".

- **Tailscale:** in the admin console, open the router's menu on the **Machines** page, choose **Edit route settings** and check the subnets and the exit node.
- **Headscale:** find the router's ID, then approve its routes. An exit node is the two default routes:

  ```bash
  headscale nodes list
  headscale nodes approve-routes --identifier 1 --routes 192.168.1.0/24,0.0.0.0/0,::/0
  ```

  The command sets the whole list, so name every route that should stay approved.

Either control server can also approve routes by itself, with `autoApprovers` in its policy.

Linux devices ignore other devices' subnets until you run `tailscale set --accept-routes` on them. Tailscale's apps for other systems use them right away.

## In the settings file

The UI writes the `tailscale` key of `/etc/nixos/router-settings.json`:

```json
{
  "tailscale": {
    "enable": true,
    "loginServer": "https://headscale.example.com",
    "authKeyFile": "/etc/router/secrets/tailscale-auth.key",
    "hostname": "router",
    "tags": ["tag:infra", "tag:subnet-router"],
    "advertiseRoutes": ["192.168.1.0/24"],
    "advertiseExitNode": false,
    "acceptRoutes": false
  }
}
```

| Key | Default | What it does |
| --- | --- | --- |
| `enable` | `false` | Runs Tailscale on the router. |
| `loginServer` | `null` | The control server's URL. `null` is Tailscale's own service. |
| `authKeyFile` | `null` | Path of the file holding the pre-auth key. Required while `enable` is on. |
| `hostname` | `null` | The router's name in the tailnet. `null` is its host name. |
| `tags` | `[]` | Tags to ask for at login. |
| `advertiseRoutes` | `[]` | Subnets offered to the tailnet. |
| `advertiseExitNode` | `false` | Offers the router as an exit node. |
| `acceptRoutes` | `false` | Uses the subnets other devices advertise. |

The settings are the whole configuration. Each apply sets every option again, so something changed on the router with `tailscale set` or `tailscale up` lasts only until then.

## What the router does

- **Opens UDP 41641 on the WAN,** so devices can connect to the router directly. Without a direct path, traffic goes through a relay, which is slower.
- **Forwards between the LAN and the tailnet,** in both directions, and turns on IPv4 and IPv6 forwarding.
- **Forwards from the tailnet to the internet** only while it is an exit node. That traffic is masqueraded behind the WAN address, over IPv4 and IPv6.
- **Trusts the tailnet like the LAN.** A tailnet device can reach every service on the router, including Cockpit, SSH and DNS. Use the control server's access rules to limit which devices may.
- **Counts the tailnet as an internal network.** The tailnet's ranges, `100.64.0.0/10` and `fd7a:115c:a1e0::/48`, and the advertised routes join Suricata's home networks ([Threat protection](../threat-protection/README.md)) and may use the router's DNS resolver.
- **Keeps its own firewall and DNS.** Tailscale normally adds firewall rules and replaces the system's DNS servers. Both are turned off here: the rules above are part of the router's own ruleset, and the router keeps using its own resolver.

The router doesn't translate addresses between the tailnet and the LAN. A LAN device sees each tailnet device's own `100.x` address. The other way round, LAN devices can open connections to tailnet devices once the LAN's subnet is approved.

### When the auth key is used

The router reads the key only when it has to log in:

- the first time;
- after you change **Login server** or **Tags**, which the control server fixes at login.

When the login expires, or the router is removed from the tailnet, the router does not renew it by itself: the tab shows **Not logged in** until the login runs again, and then the key on file is read. **Log in again**, a reboot, or a rebuild that changes the login unit runs it; save a new key first if the old one was used.

Reboots, upgrades and other changes don't need the key while the router stays logged in, so a key that has expired or was single-use does no harm. Before you change the login server or the tags, set a fresh key. With a spent one the new login fails, and the router may drop off the tailnet until it gets a new key. The LAN and the internet connection are not affected.

The login runs in the background as `router-tailscale.service`. If the control server can't be reached or refuses the key, applying still succeeds, and the router tries again at growing intervals, up to every five minutes. After setting a new key, click **Log in again** to try at once.

A new login for a changed login server or tags can time out after the control server has taken the key. When the router can't tell whether it went through, for instance because it still shows the old connection, it does not use that key again, even a reusable one: it waits until it sees the new login or finds a new key in the file. `journalctl -u router-tailscale` then says that the new login is not confirmed.

## Use the exit node

Once the exit node is approved, choose the router as **Exit node** in the Tailscale app, or run `tailscale set --exit-node=router` on Linux. All of the device's internet traffic then leaves through the router's WAN, and is inspected by Suricata while [threat protection](../threat-protection/README.md) is on.

## Open Cockpit over the tailnet

With the LAN's subnet approved, browse to the router's LAN address, such as `https://192.168.1.1:9090`.

Cockpit refuses addresses it doesn't know, and the router's tailnet address is assigned by the control server, so it isn't known when the system is built. To use that address or the router's tailnet name, add it to `router.cockpit.allowedOrigins` in the host flake (see [The web UI](../start/cockpit.md#sign-in)):

```nix
router.cockpit.allowedOrigins = [ "https://100.64.0.1:9090" ];
```

## DNS and access policies

A tailnet device is filtered only if it uses the router for DNS. To make the whole tailnet do so, set the router's tailnet address as a nameserver on the control server. To give those devices an access policy, add `100.64.0.0/10` under **Subnets (CIDR)** in the policy's **Assignments** ([Assign policies](../access-policies/assignments.md)). The **WireGuard** network doesn't include them.

## Turn it off

Turn off **Enable Tailscale** and apply. The router stops being reachable over the tailnet, but the control server still lists it, as offline. It keeps its login in `/var/lib/tailscale`, so turning Tailscale back on needs no new key. To remove the router for good, delete it on the control server too.

## If you already run Tailscale on the router

Remove every `services.tailscale` setting from the host flake before you turn this on. The build stops on settings that conflict with the router's, and two configurations would undo each other's options. Set a fresh auth key as well: the router logs in once more, because it can't tell which login server and tags the existing login used. Without a key, a router that is connected keeps its login and only gets the settings applied, as long as they don't take a new login.

## Limits

- **An accepted subnet can take over a local one.** With **Accept routes** on, a subnet from another device that overlaps the LAN wins, and the LAN's traffic goes to the tailnet. Make sure no other device advertises your LAN's range.
- **LAN and router only.** Tailnet devices can't reach the guest network or WireGuard peers through the router, even if you advertise those subnets.
- **MagicDNS names don't resolve on the LAN.** The router doesn't use the tailnet's DNS. Use addresses, or add names on the **DNS** page.
- **Devices with their own firewall may refuse the tailnet.** A computer that accepts connections only from its own subnet drops those from `100.x` addresses, as it does for WireGuard peers. Allow `100.64.0.0/10` on it.
- **UDP 41641 is taken.** An IPv4 port forward for UDP 41641 or a WireGuard tunnel on that port stops the build. So does a tunnel named `tailscale0`.

## Troubleshooting

On the router, `sudo tailscale status` and `journalctl -u router-tailscale` show more than the tab does.

- **Not logged in.** If there is a line under the state, it says why.
  - "Login needed, but there is no auth key in …": click **Set auth key…**, save a key, then click **Log in again**.
  - "Not connected: …" repeats the control server's answer. For a key that is invalid, expired or already used, create a new one and do the same.
  - No line: the router was logged in, but its login has expired or it was removed from the tailnet. Save a new key if the old one was already used, then click **Log in again**.
- **The login is refused because of a tag.** The control server's policy has to allow the tag (`tagOwners`). Some Headscale versions refuse tags asked for along with a pre-auth key. In that case leave **Tags** empty and put the tags on the key when you create it.
- **Waiting for approval on the control server.** Your tailnet requires new devices to be approved. Approve the router there; it connects by itself.
- **Connected, but the LAN doesn't answer.** Check that the route is approved, that the control server's access rules allow the connection, and on Linux devices that `--accept-routes` is on.
- **A device's connection is always relayed.** Something in front of the router blocks UDP 41641. If an ISP modem does NAT, forward the port to the router.
- **The build stops with `router.tailscale…`.** The message names the setting and the value to fix. Cockpit makes the same checks and lists the problems above the **Save** button.
