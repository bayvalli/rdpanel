import { describe, expect, it } from "vitest";

import { clientConfig, configFileName, newKeyPair, publicKeyOf } from "@/lib/wireguard";

const wg = { address: "10.66.66.1/24", client_endpoint: "vpn.example.org:51820", public_key: "SERVER=" };

describe("wireguard", () => {
  it("derives the same public key as OpenSSL", () => {
    const hex = "77076d0a7318a57d3c16c17251b26645df4c2f92ebc0992ac177fba51db92c2a";
    const secret = Uint8Array.from(hex.match(/../g)!, (b) => parseInt(b, 16));
    expect(publicKeyOf(secret)).toBe("+KlTWi0v9gXo4UTVT071xiMTogVduyH93T/ZwpnrAV0=");
  });

  it("makes a new 32-byte pair every time", () => {
    const a = newKeyPair();
    const b = newKeyPair();
    for (const k of [a.privateKey, a.publicKey]) expect(atob(k)).toHaveLength(32);
    expect(a.privateKey).not.toBe(b.privateKey);
  });

  it("routes only the panel through the tunnel", () => {
    expect(clientConfig(wg, "10.66.66.2", "SECRET=")).toBe(
      "[Interface]\nPrivateKey = SECRET=\nAddress = 10.66.66.2/32\n\n[Peer]\nPublicKey = SERVER=\nEndpoint = vpn.example.org:51820\nAllowedIPs = 10.66.66.1/32\nPersistentKeepalive = 25\n",
    );
    expect(clientConfig(wg, "10.66.66.2")).not.toContain("PrivateKey");
  });

  it.each([
    ["Ayşe'nin MacBook Pro'su", "Ayse-nin-MacBoo.conf"],
    ["Işık", "Isik.conf"],
    ["../..", "rdpanel.conf"],
    ["电脑", "rdpanel.conf"],
  ])("names the file for %s so that the apps import it", (device, file) => {
    expect(configFileName(device)).toBe(file);
  });
});
