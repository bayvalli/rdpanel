import { http, HttpResponse } from "msw";

import type { Schemas } from "@/api/client";
import { iso } from "@/mocks/data";

type S = Schemas;
const B = "/api/v1/admin";

const ok = (body: unknown, status = 200) => HttpResponse.json(body as never, { status });
const invalid = (fields: Record<string, string>) =>
  HttpResponse.json({ error: { code: "validation_failed", message: "invalid VPN settings", fields } }, { status: 400 });

const vpn: S["VPNStatus"] = {
  http_port: 21114,
  https: null,
  via: null,
  wireguard: {
    enabled: false,
    running: false,
    error: null,
    diagnosis: null,
    endpoint: "rd.example.org",
    client_endpoint: "rd.example.org:51820",
    listen_port: 51820,
    address: "10.66.66.1/24",
    public_key: null,
    peers: [],
  },
  tailscale: { enabled: false, running: false, error: null, hostname: "rdpanel", state: null, login_url: null, dns_name: null, ips: [] },
};
let nextId = 1;

export const vpnHandlers = [
  http.get(`${B}/vpn`, () => ok(vpn)),

  http.put(`${B}/vpn/wireguard`, async ({ request }) => {
    const body = (await request.json()) as S["VPNWireGuardInput"];
    const wg = vpn.wireguard;
    if (body.endpoint !== undefined && !/^[A-Za-z0-9.:[\]-]+$/.test(body.endpoint)) {
      return invalid({ endpoint: "must be a host name or IP address, optionally with a port" });
    }
    if (body.listen_port !== undefined && (body.listen_port < 1 || body.listen_port > 65535)) {
      return invalid({ listen_port: "must be between 1 and 65535" });
    }
    Object.assign(wg, body);
    wg.client_endpoint = `${wg.endpoint}:${wg.listen_port}`;
    wg.running = wg.enabled;
    if (wg.enabled) wg.public_key ??= "VuZ5PhpqM3nPVXQqIAKINxmVepMuQGnH+yfwbZ6DQyY=";
    wg.diagnosis = !wg.enabled ? null : wg.peers.some((p) => p.last_handshake_at) ? "ok" : "no_packets";
    return ok(vpn);
  }),

  http.post(`${B}/vpn/wireguard/peers`, async ({ request }) => {
    const body = (await request.json()) as S["VPNPeerInput"];
    const wg = vpn.wireguard;
    if (!/^[A-Za-z0-9+/]{43}=$/.test(body.public_key)) {
      return invalid({ public_key: "must be a WireGuard key (44 characters, base64)" });
    }
    const id = nextId++;
    const peer: S["VPNPeer"] = {
      id,
      name: body.name,
      public_key: body.public_key,
      address: `10.66.66.${id + 1}`,
      endpoint: null,
      last_handshake_at: null,
      rx_bytes: 0,
      tx_bytes: 0,
      current: false,
      created_at: iso(0),
    };
    wg.peers.push(peer);
    // The device "connects" a moment later.
    setTimeout(() => {
      peer.last_handshake_at = iso(0);
      wg.diagnosis = "ok";
    }, 4_000);
    return ok(peer, 201);
  }),

  http.delete(`${B}/vpn/wireguard/peers/:id`, ({ params }) => {
    vpn.wireguard.peers = vpn.wireguard.peers.filter((p) => p.id !== Number(params.id));
    return new HttpResponse(null, { status: 204 });
  }),

  http.put(`${B}/vpn/tailscale`, async ({ request }) => {
    const body = (await request.json()) as S["VPNTailscaleInput"];
    if (body.hostname !== undefined && !/^[a-z0-9-]+$/i.test(body.hostname)) {
      return invalid({ hostname: "may contain letters, digits and hyphens (at most 63)" });
    }
    const ts = Object.assign(vpn.tailscale, body);
    ts.running = ts.enabled;
    ts.state = ts.enabled ? "NeedsLogin" : null;
    ts.login_url = ts.enabled ? "https://login.tailscale.com/a/example" : null;
    return ok(vpn);
  }),

  http.post(`${B}/vpn/tailscale/logout`, () => {
    Object.assign(vpn.tailscale, { enabled: false, running: false, state: null, login_url: null, dns_name: null, ips: [] });
    return ok(vpn);
  }),
];
