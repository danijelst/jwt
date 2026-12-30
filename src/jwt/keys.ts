import type { Algorithm } from "./algorithms.ts";
import { base64ToBytes, base64UrlToBytes, bytesToBase64Url } from "./base64url.ts";

type Bytes = Uint8Array<ArrayBuffer>;
type Usage = "sign" | "verify";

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

/** Liest einen Schlüssel als PEM, JWK oder JWK Set. */
export async function importKey(text: string, alg: Algorithm, usage: Usage, kid?: unknown): Promise<CryptoKey> {
  const source = text.trim();
  const run = source.startsWith("{") ? importJwk(source, alg, usage, kid) : importPem(source, alg, usage);
  return run.catch((error: unknown) => {
    // WebCrypto meldet Formatfehler als DOMException, meist ohne brauchbaren Text.
    if (error instanceof DOMException) {
      if (error.name === "NotSupportedError") throw new Error(`Dieser Browser unterstützt ${alg.name} nicht.`);
      throw new Error(`Der Schlüssel passt nicht zu ${alg.name} oder ist beschädigt.`);
    }
    throw error;
  });
}

async function importJwk(source: string, alg: Algorithm, usage: Usage, kid: unknown): Promise<CryptoKey> {
  let jwk: JsonWebKey & { keys?: (JsonWebKey & { kid?: string })[] };
  try {
    jwk = JSON.parse(source);
  } catch {
    throw new Error("Der JWK ist kein gültiges JSON.");
  }
  if (Array.isArray(jwk.keys)) {
    const match = kid === undefined && jwk.keys.length === 1 ? jwk.keys[0] : jwk.keys.find((k) => k.kid === kid);
    if (!match) throw new Error("Das JWK Set enthält keinen Schlüssel mit der kid aus dem Header.");
    jwk = match;
  }
  const kty = { hmac: "oct", rsa: "RSA", ec: "EC", eddsa: "OKP" }[alg.family];
  if (jwk.kty !== kty) throw new Error(`${alg.name} braucht einen JWK mit kty „${kty}“.`);
  if (usage === "sign" && !jwk.d) throw new Error("Dieser JWK ist ein öffentlicher Schlüssel. Zum Signieren wird der private gebraucht.");

  const { n, e, crv, x, y } = jwk;
  const key: JsonWebKey =
    usage === "verify"
      ? JSON.parse(JSON.stringify({ kty, n, e, crv, x, y }))
      : { ...jwk, alg: undefined, use: undefined, key_ops: undefined, ext: undefined };
  return crypto.subtle.importKey("jwk", JSON.parse(JSON.stringify(key)), alg.key, false, [usage]);
}

async function importPem(source: string, alg: Algorithm, usage: Usage): Promise<CryptoKey> {
  const match = source.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/);
  if (!match) throw new Error("Erwartet wird ein Schlüssel im PEM- oder JWK-Format.");
  const label = match[1]!;
  if (label === "ENCRYPTED PRIVATE KEY" || match[2]!.includes("ENCRYPTED")) {
    throw new Error("Der Schlüssel ist mit einem Passwort geschützt. Entschlüssle ihn zuerst mit: openssl pkey -in key.pem");
  }
  let der: Bytes;
  try {
    der = base64ToBytes(match[2]!.replace(/\s/g, ""));
  } catch {
    throw new Error("Der PEM-Inhalt ist kein gültiges Base64.");
  }

  if (label === "CERTIFICATE") {
    throw new Error("Das ist ein Zertifikat. Hol den Schlüssel heraus mit: openssl x509 -in cert.pem -pubkey -noout");
  }
  if (label === "EC PRIVATE KEY") {
    throw new Error("Das ist das ältere SEC1-Format. Wandle es um mit: openssl pkcs8 -topk8 -nocrypt -in key.pem");
  }
  const isPrivate = label.endsWith("PRIVATE KEY");
  const isPublic = label.endsWith("PUBLIC KEY");
  if (usage === "sign" && isPublic) throw new Error("Das ist ein öffentlicher Schlüssel. Zum Signieren wird der private gebraucht.");
  if (usage === "verify" && isPrivate) throw new Error("Das ist ein privater Schlüssel. Hier gehört der öffentliche hin.");
  if (!isPrivate && !isPublic) throw new Error(`Der PEM-Typ „${label}“ wird nicht unterstützt.`);

  if (label === "RSA PRIVATE KEY") der = wrapPkcs1(der, true);
  if (label === "RSA PUBLIC KEY") der = wrapPkcs1(der, false);
  return crypto.subtle.importKey(isPrivate ? "pkcs8" : "spki", der, alg.key, false, [usage]);
}

/** Verpackt einen PKCS#1-Schlüssel in PKCS#8 bzw. SPKI, denn nur das liest WebCrypto. */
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
    throw new Error(`Dieser Browser unterstützt ${alg.name} nicht.`);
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
