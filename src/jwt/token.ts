import { findAlgorithm, type Algorithm } from "./algorithms.ts";
import { base64UrlToBytes, base64UrlToText, bytesToBase64Url, textToBase64Url } from "./base64url.ts";
import { minifyJson, parseObject, tryParseObject, type JsonObject } from "./json.ts";
import { importKey, importSecret, type HmacSecret } from "./keys.ts";

export interface Keys {
  secret: HmacSecret;
  privateKey: string;
  publicKey: string;
}

export interface Part {
  /** Decoded JSON text, exactly as in the token. */
  text: string;
  error?: string;
}

export interface Decoded {
  header: Part;
  payload: Part;
  error?: string;
}

export function decodeToken(token: string): Decoded {
  const parts = token.split(".");
  const decoded: Decoded = { header: decodePart(parts[0] ?? ""), payload: decodePart(parts[1] ?? "") };
  if (parts.length === 5) {
    decoded.payload = { text: "" };
    decoded.error = "Five parts: this is an encrypted token (JWE). Only the header is readable here.";
  } else if (parts.length !== 3) {
    decoded.error = `A JWT has three parts, separated by dots. This one has ${parts.length}.`;
  } else if (decoded.header.error) decoded.error = `Header: ${decoded.header.error}`;
  else if (decoded.payload.error) decoded.error = `Payload: ${decoded.payload.error}`;
  return decoded;
}

function decodePart(part: string): Part {
  let text = "";
  try {
    text = base64UrlToText(part);
    parseObject(text);
    return { text };
  } catch (error) {
    return { text, error: (error as Error).message };
  }
}

export function encodeUnsigned(header: string, payload: string): string {
  parseObject(header);
  parseObject(payload);
  return `${textToBase64Url(minifyJson(header))}.${textToBase64Url(minifyJson(payload))}`;
}

export function hasSigningKey(alg: Algorithm, keys: Keys): boolean {
  return alg.family === "hmac" ? keys.secret.text !== "" : keys.privateKey.trim() !== "";
}

/** Signs header and payload with the algorithm from the header. */
export async function signToken(header: string, payload: string, keys: Keys): Promise<string> {
  const input = encodeUnsigned(header, payload);
  const { alg: name, kid } = parseObject(header);
  if (name === "none") return `${input}.`;
  const alg = findAlgorithm(name);
  if (!alg) throw new Error(unsupported(name));
  const key =
    alg.family === "hmac"
      ? await importSecret(keys.secret, alg, "sign")
      : await importKey(keys.privateKey, alg, "sign", kid);
  const signature = await crypto.subtle.sign(alg.sign, key, new TextEncoder().encode(input));
  return `${input}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

export type Verdict =
  | { state: "valid" }
  | { state: "invalid" }
  | { state: "unsigned" }
  | { state: "missing-key"; message: string }
  | { state: "error"; message: string };

export async function verifyToken(token: string, keys: Keys): Promise<Verdict> {
  const { header, error } = decodeToken(token);
  if (error) return { state: "error", message: error };
  const [head, body, signature] = token.split(".") as [string, string, string];
  const { alg: name, kid, crit, b64 } = parseObject(header.text);
  if (name === "none") return { state: "unsigned" };
  // RFC 7515, 4.1.11: a token with an extension that isn't understood must not count as valid. None are supported here.
  if (crit !== undefined) {
    return { state: "error", message: `The header demands extensions that are not supported here (“crit”: ${JSON.stringify(crit)}).` };
  }
  if (b64 === false) return { state: "error", message: "Tokens with an unencoded payload (“b64”: false) are not supported." };
  const alg = findAlgorithm(name);
  if (!alg) return { state: "error", message: unsupported(name) };
  const symmetric = alg.family === "hmac";
  if (symmetric ? !keys.secret.text : !keys.publicKey.trim()) {
    return {
      state: "missing-key",
      message: symmetric ? "Enter the secret to verify the signature." : "Enter the public key to verify the signature.",
    };
  }
  try {
    const key = symmetric
      ? await importSecret(keys.secret, alg, "verify")
      : await importKey(keys.publicKey, alg, "verify", kid);
    const ok = await crypto.subtle.verify(alg.sign, key, base64UrlToBytes(signature), new TextEncoder().encode(`${head}.${body}`));
    return { state: ok ? "valid" : "invalid" };
  } catch (e) {
    return { state: "error", message: (e as Error).message };
  }
}

function unsupported(name: unknown): string {
  return name === undefined
    ? "The header is missing “alg”, the algorithm."
    : `The algorithm “${String(name)}” is not supported.`;
}

export function headerOf(text: string): JsonObject {
  return tryParseObject(text) ?? {};
}
