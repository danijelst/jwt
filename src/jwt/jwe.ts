import { compactDecrypt, CompactEncrypt, errors, exportPKCS8, generateKeyPair } from "jose";
import { base64UrlToBytes } from "./base64url.ts";
import { tryParseObject, type JsonObject } from "./json.ts";
import { importKey, secretBytes, selectJwk, type HmacSecret, type Jwk, type KeySpec } from "./keys.ts";
import { decodeToken, headerOf } from "./token.ts";

/** Key lengths in bytes. With “dir”, the shared key encrypts the content itself. */
const CONTENT_KEY_BYTES: Record<string, number> = {
  A128GCM: 16,
  A192GCM: 24,
  A256GCM: 32,
  "A128CBC-HS256": 32,
  "A192CBC-HS384": 48,
  "A256CBC-HS512": 64,
};
const OAEP_HASHES: Record<string, string> = {
  "RSA-OAEP": "SHA-1",
  "RSA-OAEP-256": "SHA-256",
  "RSA-OAEP-384": "SHA-384",
  "RSA-OAEP-512": "SHA-512",
};

const CURVES = ["P-256", "P-384", "P-521", "X25519"];

/** The header sets the number of iterations. Without a limit, a pasted token could keep the browser busy for hours. */
const MAX_ITERATIONS = 10_000_000;

export function isEncrypted(token: string): boolean {
  return token.split(".").length === 5;
}

export type KeyNeeded =
  | { kind: "shared"; bytes: number }
  | { kind: "password" }
  | { kind: "private"; spec: KeySpec; usage: "decrypt" | "deriveBits" };

/** What the header demands as key. Throws if the token can't be decrypted here. */
export function keyNeededFor(header: JsonObject): KeyNeeded {
  const { alg, enc, epk } = header;
  if (alg === undefined) throw new Error("The header is missing “alg”, the key algorithm.");
  if (enc === undefined) throw new Error("The header is missing “enc”, the content encryption.");
  if (typeof enc !== "string" || !Object.hasOwn(CONTENT_KEY_BYTES, enc)) {
    throw new Error(`The content encryption “${String(enc)}” is not supported.`);
  }
  if (alg === "RSA1_5") throw new Error("“RSA1_5” is outdated and insecure. Browsers can't decrypt it.");
  if (typeof alg === "string") {
    if (alg === "dir") return { kind: "shared", bytes: CONTENT_KEY_BYTES[enc]! };
    const aes = alg.match(/^A(128|192|256)(GCM)?KW$/);
    if (aes) return { kind: "shared", bytes: Number(aes[1]) / 8 };
    if (/^PBES2-HS(256\+A128|384\+A192|512\+A256)KW$/.test(alg)) return { kind: "password" };
    if (Object.hasOwn(OAEP_HASHES, alg)) {
      const key = { name: "RSA-OAEP", hash: OAEP_HASHES[alg]! };
      return { kind: "private", spec: { name: alg, family: "rsa", key }, usage: "decrypt" };
    }
    if (/^ECDH-ES(\+A(128|192|256)KW)?$/.test(alg)) {
      // The sender's one-time key is on the same curve as ours.
      const crv = (epk as Jwk | null | undefined)?.crv;
      if (crv === undefined) throw new Error("The header is missing “epk”, the sender's public key.");
      if (!CURVES.includes(crv)) throw new Error(`The curve “${String(crv)}” is not supported.`);
      const spec: KeySpec =
        crv === "X25519"
          ? { name: alg, family: "eddsa", key: { name: "X25519" } }
          : { name: alg, family: "ec", key: { name: "ECDH", namedCurve: crv } };
      return { kind: "private", spec, usage: "deriveBits" };
    }
  }
  throw new Error(`The algorithm “${String(alg)}” is not supported.`);
}

export type Decryption =
  | { state: "decrypted"; kind: "claims" | "token" | "text" | "binary"; text: string }
  | { state: "failed" | "missing-key" | "error"; message: string };

const KEY_NAMES = { shared: "shared key", password: "password", private: "private key" };

/** base64url applies only to a shared key that is not a JWK. */
export async function decryptToken(token: string, key: HmacSecret): Promise<Decryption> {
  try {
    const { header } = decodeToken(token);
    if (header.error) throw new Error(`Header: ${header.error}`);
    const fields = headerOf(header.text);
    const needed = keyNeededFor(fields);
    if (typeof fields.p2c === "number" && fields.p2c > MAX_ITERATIONS) {
      throw new Error(`The header asks for ${fields.p2c} iterations (“p2c”). That would block your browser.`);
    }
    if (!key.text.trim()) {
      return { state: "missing-key", message: `Enter the ${KEY_NAMES[needed.kind]} to decrypt this token.` };
    }
    if (`${fields.alg} ${fields.enc}`.includes("A192")) await checkAes192();

    const { plaintext } = await compactDecrypt(token, await loadKey(needed, key, fields), {
      keyManagementAlgorithms: [String(fields.alg)],
      maxPBES2Count: MAX_ITERATIONS,
    });
    return describe(plaintext);
  } catch (error) {
    if (error instanceof errors.JWEDecryptionFailed) {
      return { state: "failed", message: "Decryption failed: the key doesn't match or the token was changed" };
    }
    if (error instanceof errors.JOSENotSupported) {
      return { state: "error", message: `The token uses something that is not supported here. ${error.message}` };
    }
    if (error instanceof errors.JWEInvalid) return { state: "error", message: `The token is damaged. ${error.message}` };
    return { state: "error", message: (error as Error).message };
  }
}

async function loadKey(needed: KeyNeeded, key: HmacSecret, header: JsonObject): Promise<CryptoKey | Uint8Array> {
  if (needed.kind === "private") return importKey(key.text, needed.spec, needed.usage, header.kid);
  if (needed.kind === "password") return new TextEncoder().encode(key.text);
  const jwk = tryParseObject(key.text) as (Jwk & { keys?: Jwk[] }) | null;
  let bytes: Uint8Array;
  if (jwk) {
    const spec: KeySpec = { name: String(header.alg), family: "hmac", key: { name: "AES-GCM" } };
    const { kty, k } = Array.isArray(jwk.keys) ? selectJwk(jwk.keys, spec, header.kid, "enc") : jwk;
    if (kty !== "oct" || typeof k !== "string") throw new Error(`${spec.name} needs a JWK with kty “oct”.`);
    bytes = base64UrlToBytes(k);
  } else {
    // Shared keys often come in standard Base64.
    const text = key.base64url ? key.text.replace(/\+/g, "-").replace(/\//g, "_") : key.text;
    bytes = secretBytes({ ...key, text });
  }
  if (bytes.length !== needed.bytes) {
    throw new Error(`The key must have exactly ${needed.bytes} bytes. This one has ${bytes.length}.`);
  }
  return bytes;
}

/** Chrome lacks AES-192. jose would report that as a wrong key. */
async function checkAes192() {
  try {
    await crypto.subtle.importKey("raw", new Uint8Array(24), "AES-GCM", false, ["decrypt"]);
  } catch {
    throw new Error("This browser does not support AES with 192 bits.");
  }
}

function describe(plaintext: Uint8Array): Decryption {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(plaintext);
  } catch {
    return { state: "decrypted", kind: "binary", text: "" };
  }
  const isToken = isEncrypted(text) ? !decodeToken(text).header.error : !decodeToken(text).error;
  return { state: "decrypted", kind: isToken ? "token" : tryParseObject(text) ? "claims" : "text", text };
}

export async function encryptedExample(): Promise<{ token: string; privateKey: string }> {
  const alg = "RSA-OAEP-256";
  const pair = await generateKeyPair(alg, { extractable: true });
  const now = Math.floor(Date.now() / 1000);
  const claims = { sub: "1234567890", name: "Jane Doe", role: "admin", iat: now, exp: now + 3600 };
  const token = await new CompactEncrypt(new TextEncoder().encode(JSON.stringify(claims)))
    .setProtectedHeader({ alg, enc: "A256GCM", typ: "JWT" })
    .encrypt(pair.publicKey);
  return { token, privateKey: await exportPKCS8(pair.privateKey) };
}
