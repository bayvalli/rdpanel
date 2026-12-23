# Built-in VPN: WireGuard and Tailscale

RD Panel can serve the panel and the RustDesk client API inside a private network, so that
port 21114 does not have to be open to the internet. Both VPNs are part of the panel process:

- nothing to install on the server, no kernel interface, no root and no `NET_ADMIN`;
- a connected device reaches the panel's HTTP port and nothing else on the server (a
  Tailscale node also answers Tailscale's own PeerAPI);
- only traffic to the panel goes through the tunnel. Remote sessions still use hbbs/hbbr.

Set them up under **System → VPN** (admins only). Both are off by default.

## WireGuard

1. Open the UDP port (51820 by default) in the server's firewall. With Docker bridge
   networking, publish it too: `-p 51820:51820/udp`. The panel does not change the firewall.
2. Turn WireGuard on and check the public address.
3. **Add device**: scan the QR code with the WireGuard app on a phone, or import the file on
   a computer. The configuration is shown once. The device's private key is made in the
   browser and is not sent to the server.
4. In RustDesk, set the API server to the address shown on the page
   (`http://10.66.66.1:21114` by default).

A device needs the VPN to sign in, to sync the address book and to open the panel. It does
not need it for remote sessions.

### When a device does not connect

WireGuard ignores bad packets silently, so the page says what it sees:

| message | meaning |
|---|---|
| No packets have arrived | firewall, or the UDP port is not published |
| Wrong server key | `PublicKey` under `[Peer]` on the device is not this server's |
| Key not in the list | the device's own key was never added, or was removed |

A device that was removed and added again with the same key may need up to a minute.

### Command line

For the first device, when the panel itself is only reachable through the VPN, and for
recovery. Start the panel once before (it creates the secret key); a running panel picks
changes up within 10 seconds.

```sh
rdpanel vpn setup --endpoint vpn.example.com
rdpanel vpn add-device MacBook > MacBook.conf     # contains the private key
rdpanel vpn add-device --public-key <key> iPhone  # the key stays on the device
rdpanel vpn list
rdpanel vpn remove-device MacBook
```

To move from an existing WireGuard server, keep its key and addresses; the devices then need
no change. Stop the old server first, both cannot use the same UDP port:

```sh
rdpanel vpn setup --endpoint <same> --address <same> --server-key-stdin < server.key
rdpanel vpn add-device --public-key <key> --address 10.66.66.2 MacBook
```

### HTTPS

The panel can have its own name with a trusted certificate inside WireGuard, for example
`https://panel.example.com`, while it stays unreachable from the internet. It gets and renews
a Let's Encrypt certificate itself, without credentials of your DNS provider: only the name
of the check record is delegated to this server.

| DNS record | type | value |
|---|---|---|
| `panel` | A, no proxy | the server's VPN address (`10.66.66.1`) |
| `_acme-challenge.panel` | NS | a public name of this server |

```yaml
    environment:
      RDPANEL_ACME_HOST: panel.example.com
      RDPANEL_PUBLIC_URL: https://panel.example.com
    ports:
      - "53:5353/udp"
      - "53:5353/tcp"
```

- Port 53 must be open in the firewall, also later: certificates are renewed after two
  thirds of their lifetime. The panel answers there only while a certificate is being
  issued, and only for that one name.
- Do not switch `RDPANEL_PUBLIC_URL` to `https://` before the VPN page shows the HTTPS
  address: sign-in to the panel then works over HTTPS only.
- Port 80 redirects to HTTPS. The plain port (21114) stays open inside the VPN for the
  RustDesk client API.
- When renewal fails until the certificate expires, the VPN page shows why. To sign in
  meanwhile, set `RDPANEL_PUBLIC_URL` to `http://10.66.66.1:21114` for that time.
- The host name becomes public in certificate transparency logs.
- Private keys are encrypted in the database, like the VPN keys.

## Tailscale

Turn it on, open the sign-in link and add the server to your Tailscale account. No port has
to be opened. The API server for RustDesk is then the address shown on the page.

The node uploads no logs to Tailscale. **Sign out** removes it from the tailnet.

## Security notes

- The server's WireGuard key and the Tailscale node state are encrypted in the database with
  the panel's secret key. They are not part of the settings backup.
- The VPN is a network, not a login: devices still sign in to the panel.
- Forwarding headers such as `X-Forwarded-For` are ignored on requests from a VPN.
- You cannot turn off the VPN you are connected through, or remove your own device.
- `/metrics` and `/internal` answer 404 to VPN devices, whatever their IP allow-lists say.
- API tokens never see the Tailscale sign-in link: whoever opens it owns the node.
- Without [HTTPS](#https), the panel is served over plain HTTP inside the tunnel, which encrypts it. If
  `RDPANEL_ADMIN_URL` (or `RDPANEL_PUBLIC_URL`) is `https://`, session cookies are only sent
  over HTTPS, and signing in to the panel at the VPN address does not work. The RustDesk
  client API is not affected.
