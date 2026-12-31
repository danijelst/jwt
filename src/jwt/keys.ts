import type { Algorithm } from "./algorithms.ts";
import { base64ToBytes, base64UrlToBytes, bytesToBase64Url } from "./base64url.ts";

type Bytes = Uint8Array<ArrayBuffer>;
type Usage = "sign" | "verify" | "decrypt" | "deriveBits";

/** What importKey needs to know about an algorithm. Besides signing, this also fits decryption. */
export type KeySpec = Pick<Algorithm, "name" | "family"> & { key: Algorithm["key"] | { name: string } };

const PUBLIC_KEY_GIVEN = {
  sign: "This is a public key. Signing needs the private key.",
  decrypt: "This is a public key. Decrypting needs the private key.",
  deriveBits: "This is a public key. Decrypting needs the private key.",
};

export interface HmacSecret {
  text: string;
  base64url: boolean;
}

export function secretBytes(secret: HmacSecret): Bytes {
  return secret.base64url
    ? base64UrlToBytes(secret.text.trim().replace(/=+$/, ""))
    : new TextEncoder().encode(secret.text);
}

export async function importSecret(secret: HmacSecret, alg: Algorithm, usage: Usage): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", secretBytes(secret), alg.key, false, [usage]);
}

/** Reads a key as PEM, JWK or JWK Set. */
export async function importKey(text: string, alg: KeySpec, usage: Usage, kid?: unknown, extractable = false): Promise<CryptoKey> {
  const source = text.trim();
  const run = source.startsWith("{") ? importJwk(source, alg, usage, kid, extractable) : importPem(source, alg, usage, extractable);
  return run.catch((error: unknown) => {
    // WebCrypto reports format errors as DOMException, mostly without a useful message.
    if (error instanceof DOMException) {
      if (error.name === "NotSupportedError") throw new Error(`This browser does not support ${alg.name}.`);
      throw new Error(`The key does not fit ${alg.name} or is damaged.`);
    }
    throw error;
  });
}

export type Jwk = JsonWebKey & { kid?: string };

const KEY_TYPES = { hmac: "oct", rsa: "RSA", ec: "EC", eddsa: "OKP" } as const;

/** Picks the key by kid. Without a kid, the choice must be unambiguous. */
export function selectJwk(keys: Jwk[], alg: KeySpec, kid: unknown, use: "sig" | "enc" = "sig"): Jwk {
  if (kid !== undefined) {
    const matches = keys.filter((k) => k.kid === kid);
    // Keys of different types may share a kid (RFC 7517, 4.5).
    const match = matches.find((k) => k.kty === KEY_TYPES[alg.family]) ?? matches[0];
    if (!match) throw new Error("The JWK Set has no key with the kid from the header.");
    return match;
  }
  if (keys.length === 1) return keys[0]!;
  const crv = "namedCurve" in alg.key ? alg.key.namedCurve : undefined;
  const fitting = keys.filter(
    (k) => k.kty === KEY_TYPES[alg.family] && (!k.use || k.use === use) && (!k.alg || k.alg === alg.name) && (!crv || k.crv === crv),
  );
  if (fitting.length === 1) return fitting[0]!;
  throw new Error(
    fitting.length === 0
      ? `The JWK Set has no key for ${alg.name}.`
      : `The header has no kid, and ${fitting.length} keys in the JWK Set fit ${alg.name}.`,
  );
}

async function importJwk(source: string, alg: KeySpec, usage: Usage, kid: unknown, extractable: boolean): Promise<CryptoKey> {
  let jwk: Jwk & { keys?: Jwk[] };
  try {
    jwk = JSON.parse(source);
  } catch {
    throw new Error("The JWK is not valid JSON.");
  }
  if (Array.isArray(jwk.keys)) {
    jwk = selectJwk(jwk.keys, alg, kid, usage === "sign" || usage === "verify" ? "sig" : "enc");
  }
  const kty = KEY_TYPES[alg.family];
  if (jwk.kty !== kty) throw new Error(`${alg.name} needs a JWK with kty “${kty}”.`);
  if (usage !== "verify" && !jwk.d) throw new Error(PUBLIC_KEY_GIVEN[usage]);

  const { n, e, crv, x, y } = jwk;
  const key: JsonWebKey =
    usage === "verify"
      ? JSON.parse(JSON.stringify({ kty, n, e, crv, x, y }))
      : { ...jwk, alg: undefined, use: undefined, key_ops: undefined, ext: undefined };
  return crypto.subtle.importKey("jwk", JSON.parse(JSON.stringify(key)), alg.key, extractable, [usage]);
}

async function importPem(source: string, alg: KeySpec, usage: Usage, extractable: boolean): Promise<CryptoKey> {
  const match = source.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/);
  if (!match) throw new Error("Expected a key in PEM or JWK format.");
  const label = match[1]!;
  if (label === "ENCRYPTED PRIVATE KEY" || match[2]!.includes("ENCRYPTED")) {
    throw new Error("The key is protected with a password. Decrypt it first with: openssl pkey -in key.pem");
  }
  let der: Bytes;
  try {
    der = base64ToBytes(match[2]!.replace(/\s/g, ""));
  } catch {
    throw new Error("The PEM content is not valid Base64.");
  }

  if (label === "CERTIFICATE") {
    throw new Error("This is a certificate. Extract the key with: openssl x509 -in cert.pem -pubkey -noout");
  }
  if (label === "EC PRIVATE KEY") {
    throw new Error("This is the older SEC1 format. Convert it with: openssl pkcs8 -topk8 -nocrypt -in key.pem");
  }
  const isPrivate = label.endsWith("PRIVATE KEY");
  const isPublic = label.endsWith("PUBLIC KEY");
  if (usage !== "verify" && isPublic) throw new Error(PUBLIC_KEY_GIVEN[usage]);
  if (usage === "verify" && isPrivate) throw new Error("This is a private key. The public key belongs here.");
  if (!isPrivate && !isPublic) throw new Error(`The PEM type “${label}” is not supported.`);

  if (label === "RSA PRIVATE KEY") der = wrapPkcs1(der, true);
  if (label === "RSA PUBLIC KEY") der = wrapPkcs1(der, false);
  return crypto.subtle.importKey(isPrivate ? "pkcs8" : "spki", der, alg.key, extractable, [usage]);
}

/** Wraps a PKCS#1 key in PKCS#8 or SPKI, the only formats WebCrypto reads. */
function wrapPkcs1(der: Bytes, isPrivate: boolean): Bytes {
  const version = [0x02, 0x01, 0x00];
  // SEQUENCE { OID rsaEncryption, NULL }
  const rsa = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
  return isPrivate
    ? tlv(0x30, [...version, ...rsa, ...tlv(0x04, der)])
    : tlv(0x30, [...rsa, ...tlv(0x03, [0x00, ...der])]);
}

function tlv(tag: number, content: ArrayLike<number>): Bytes {
  const length: number[] = [];
  if (content.length < 0x80) length.push(content.length);
  else {
    for (let n = content.length; n > 0; n >>= 8) length.unshift(n & 0xff);
    length.unshift(0x80 | length.length);
  }
  return Uint8Array.from([tag, ...length, ...Array.from(content)]);
}

export async function generateKeyPair(alg: Algorithm): Promise<{ privateKey: string; publicKey: string }> {
  const params =
    alg.family === "rsa" ? { ...alg.key, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) } : alg.key;
  let pair: CryptoKeyPair;
  try {
    pair = (await crypto.subtle.generateKey(params, true, ["sign", "verify"])) as CryptoKeyPair;
  } catch {
    throw new Error(`This browser does not support ${alg.name}.`);
  }
  return {
    privateKey: toPem("PRIVATE KEY", await crypto.subtle.exportKey("pkcs8", pair.privateKey)),
    publicKey: toPem("PUBLIC KEY", await crypto.subtle.exportKey("spki", pair.publicKey)),
  };
}

export function generateSecret(alg: Algorithm): HmacSecret {
  return { text: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(alg.minSecretBytes ?? 32))), base64url: true };
}

function toPem(label: string, der: ArrayBuffer): string {
  const base64 = btoa(String.fromCharCode(...new Uint8Array(der)));
  return `-----BEGIN ${label}-----\n${base64.match(/.{1,64}/g)!.join("\n")}\n-----END ${label}-----`;
}
