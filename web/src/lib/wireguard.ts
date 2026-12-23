import { x25519 } from "@noble/curves/ed25519.js";

import type { Schemas } from "@/api/client";

const base64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));

/** The public key of a private key, both raw. */
export const publicKeyOf = (privateKey: Uint8Array) => base64(x25519.getPublicKey(privateKey));

/**
 * A new WireGuard key pair. Made in the browser so that the private key never
 * reaches the server. (WebCrypto is no option: the panel may be opened over
 * plain HTTP inside the VPN, where crypto.subtle does not exist.)
 */
export function newKeyPair(): { privateKey: string; publicKey: string } {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  return { privateKey: base64(secret), publicKey: publicKeyOf(secret) };
}

/** The server's address in the tunnel, without the prefix. */
export const serverAddress = (wg: Pick<Schemas["VPNWireGuard"], "address">) => wg.address.split("/")[0] ?? "";

/**
 * Configuration for the WireGuard app. Only the panel's address goes through
 * the tunnel; without privateKey the line is left for the app's own key.
 */
export function clientConfig(
  wg: Pick<Schemas["VPNWireGuard"], "address" | "client_endpoint" | "public_key">,
  address: string,
  privateKey?: string,
): string {
  return [
    "[Interface]",
    ...(privateKey ? [`PrivateKey = ${privateKey}`] : []),
    `Address = ${address}/32`,
    "",
    "[Peer]",
    `PublicKey = ${wg.public_key ?? ""}`,
    `Endpoint = ${wg.client_endpoint}`,
    `AllowedIPs = ${serverAddress(wg)}/32`,
    "PersistentKeepalive = 25",
    "",
  ].join("\n");
}

/** A tunnel name the WireGuard apps accept: they reject other file names. */
export function configFileName(device: string): string {
  const name = device
    .normalize("NFKD")
    .replace(/\p{M}+/gu, "")
    .replace(/ı/g, "i")
    .replace(/[^A-Za-z0-9_=+.-]+/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "")
    .slice(0, 15);
  return `${name || "rdpanel"}.conf`;
}
