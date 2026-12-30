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
  /** Dekodierter JSON-Text, unverändert wie im Token. */
  text: string;
  error?: string;
}

export interface Decoded {
  header: Part;
  payload: Part;
  error?: string;
}

/** Entfernt, was beim Kopieren oft mitkommt: „Bearer“, Umbrüche, Leerzeichen. */
export function cleanToken(input: string): string {
  return input.replace(/^\s*(authorization:\s*)?bearer\s+/i, "").replace(/\s+/g, "");
}

export function decodeToken(token: string): Decoded {
  const parts = token.split(".");
  const decoded: Decoded = { header: decodePart(parts[0] ?? ""), payload: decodePart(parts[1] ?? "") };
  if (parts.length === 5) {
    decoded.payload = { text: "" };
    decoded.error = "Fünf Teile: Das ist ein verschlüsseltes Token (JWE). Lesbar ist hier nur der Header.";
  } else if (parts.length !== 3) {
    decoded.error = `Ein JWT hat drei Teile, getrennt durch Punkte. Hier ${parts.length === 1 ? "ist es einer" : `sind es ${parts.length}`}.`;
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

/** Signiert Header und Payload mit dem Algorithmus aus dem Header. */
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
  const { alg: name, kid } = parseObject(header.text);
  if (name === "none") return { state: "unsigned" };
  const alg = findAlgorithm(name);
  if (!alg) return { state: "error", message: unsupported(name) };
  const symmetric = alg.family === "hmac";
  if (symmetric ? !keys.secret.text : !keys.publicKey.trim()) {
    return {
      state: "missing-key",
      message: symmetric ? "Gib das Secret ein, um die Signatur zu prüfen." : "Gib den öffentlichen Schlüssel ein, um die Signatur zu prüfen.",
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
    ? "Im Header fehlt „alg“, der Algorithmus."
    : `Der Algorithmus „${String(name)}“ wird nicht unterstützt.`;
}

export function headerOf(text: string): JsonObject {
  return tryParseObject(text) ?? {};
}
