import { api, type Schemas } from "@/api/client";

export type VPNStatus = Schemas["VPNStatus"];
export type VPNPeer = Schemas["VPNPeer"];

export const vpnKey = ["vpn"] as const;

export const vpnApi = {
  get: () => api.request<VPNStatus>("/vpn"),
  updateWireGuard: (body: Schemas["VPNWireGuardInput"]) => api.request<VPNStatus>("/vpn/wireguard", { method: "PUT", body }),
  addPeer: (body: Schemas["VPNPeerInput"]) => api.request<VPNPeer>("/vpn/wireguard/peers", { method: "POST", body }),
  removePeer: (id: number) => api.request<void>(`/vpn/wireguard/peers/${id}`, { method: "DELETE" }),
  updateTailscale: (body: Schemas["VPNTailscaleInput"]) => api.request<VPNStatus>("/vpn/tailscale", { method: "PUT", body }),
  logoutTailscale: () => api.request<VPNStatus>("/vpn/tailscale/logout", { method: "POST" }),
};
