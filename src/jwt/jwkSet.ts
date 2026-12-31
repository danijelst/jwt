import { findAlgorithm, type Algorithm } from "./algorithms.ts";
import { bytesToBase64Url } from "./base64url.ts";
import { parseObject } from "./json.ts";
import { importKey, type Jwk } from "./keys.ts";

export interface JwkSetEntry {
  /** Thumbprint of the key. Stays the same when the kid is edited. */
  id: string;
  jwk: Jwk;
}

const CURVE_ALGORITHMS: Record<string, string> = { "P-256": "ES256", "P-384": "ES384", "P-521": "ES512", Ed25519: "EdDSA" };

/**
 * Reads the public keys from a PEM, JWK or JWK Set. Private keys are reduced
 * to their public half. Keys that can't be published are counted as skipped.
 */
export async function readPublicKeys(text: string, alg: Algorithm): Promise<{ entries: JwkSetEntry[]; skipped: number }> {
  const source = text.trim();
  if (!source.startsWith("{")) {
    const usage = /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(source) ? "sign" : "verify";
    const key = await importKey(source, alg, usage, undefined, true);
    return { entries: [await toEntry(await crypto.subtle.exportKey("jwk", key), {}, alg)], skipped: 0 };
  }

  const parsed = parseObject(source);
  if (!Array.isArray(parsed.keys)) return { entries: [await readJwk(parsed, alg)], skipped: 0 };
  const results = await Promise.allSettled(parsed.keys.map((key) => readJwk(key, alg)));
  const entries = results.flatMap((result) => (result.status === "fulfilled" ? [result.value] : []));
  if (entries.length === 0) throw new Error("The JWK Set has no public key that can be used here.");
  return { entries, skipped: results.length - entries.length };
}

async function readJwk(value: unknown, current: Algorithm): Promise<JwkSetEntry> {
  const jwk = (typeof value === "object" && value !== null ? value : {}) as Jwk;
  if (jwk.kty === "oct") throw new Error("This JWK is a shared secret. It must never be published.");
  // The key itself decides how it is read, not the algorithm in the header.
  const alg = findAlgorithm(jwk.kty === "RSA" ? "RS256" : CURVE_ALGORITHMS[jwk.crv ?? ""]);
  if (!alg) throw new Error("This type of key is not supported.");
  const key = await importKey(JSON.stringify(jwk), alg, "verify", undefined, true);
  return toEntry(await crypto.subtle.exportKey("jwk", key), jwk, current);
}

/** Copies the public fields by name, so nothing private can slip through. */
async function toEntry(key: JsonWebKey, source: Jwk, current: Algorithm): Promise<JwkSetEntry> {
  const { kty, n, e, crv, x, y } = key;
  const members = { kty, n, e, crv, x, y };
  const id = await thumbprint(members);
  const kid = typeof source.kid === "string" && source.kid ? source.kid : undefined;
  let { use, alg } = source;
  if (!alg && use !== "enc") alg = kty === "RSA" ? (current.family === "rsa" ? current.name : undefined) : CURVE_ALGORITHMS[crv!];
  if (!use && (!alg || findAlgorithm(alg))) use = "sig";
  return { id, jwk: JSON.parse(JSON.stringify({ kty, kid, use, alg, n, e, crv, x, y })) };
}

/** Thumbprint per RFC 7638: the required fields in alphabetical order, hashed with SHA-256. */
async function thumbprint({ kty, n, e, crv, x, y }: JsonWebKey): Promise<string> {
  const text = JSON.stringify({ crv, e, kty, n, x, y });
  return bytesToBase64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}

/**
 * Adds the keys that are not in the set yet. A key without a kid gets the
 * preferred one, unless that is taken or several are added, else its thumbprint.
 */
export function addKeys(set: JwkSetEntry[], added: JwkSetEntry[], preferredKid: unknown): JwkSetEntry[] {
  const next = [...set];
  for (const { id, jwk } of added) {
    if (next.some((entry) => entry.id === id)) continue;
    const free = typeof preferredKid === "string" && preferredKid && !next.some((entry) => entry.jwk.kid === preferredKid);
    const kid = jwk.kid ?? (free && added.length === 1 ? preferredKid : id);
    next.push({ id, jwk: withKid(jwk, kid) });
  }
  return next;
}

/** An empty kid is left out, because the field is optional. */
export function withKid({ kty, kid: _, ...rest }: Jwk, kid: string): Jwk {
  return kid ? { kty, kid, ...rest } : { kty, ...rest };
}

export function hasDuplicateKid(set: JwkSetEntry[], kid: string | undefined): boolean {
  return kid !== undefined && set.filter((entry) => entry.jwk.kid === kid).length > 1;
}

export function formatJwkSet(set: JwkSetEntry[]): string {
  return JSON.stringify({ keys: set.map((entry) => entry.jwk) }, null, 2);
}
