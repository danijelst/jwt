import type { Algorithm } from "./algorithms.ts";
import { parseObject, prettyJson, type JsonObject } from "./json.ts";
import { selectJwk, type Jwk } from "./keys.ts";

const DISCOVERY = "/.well-known/openid-configuration";
const TIMEOUT = 10_000;

export interface LoadedJwks {
  /** Address of the JWK Set itself, also when it was found through a discovery document. */
  url: string;
  /** The JWK Set as JSON text. */
  text: string;
}

/** Loads a JWK Set from its own address, a discovery document or a bare domain. */
export async function loadJwks(input: string, signal: AbortSignal): Promise<LoadedJwks> {
  let url = checkUrl(input);
  if (url.pathname === "/" && !url.search) url = new URL(DISCOVERY, url);
  let source = await fetchJson(url, signal);
  if (!Array.isArray(source.keys) && typeof source.jwks_uri === "string") {
    url = checkUrl(source.jwks_uri);
    source = await fetchJson(url, signal);
  }
  if (!Array.isArray(source.keys)) throw new Error("This address returns neither a JWK Set nor an OpenID configuration.");
  const keys = source.keys.filter((key) => typeof key === "object" && key !== null);
  if (keys.length === 0) throw new Error("The JWK Set at this address is empty.");
  return { url: url.href, text: prettyJson(JSON.stringify({ keys })) };
}

function checkUrl(input: string): URL {
  const text = input.trim();
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
  } catch {
    throw new Error("Enter a web address, such as https://example.com/.well-known/jwks.json.");
  }
  // Browsers block plain http from an https page, except for the own computer.
  const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
  if (url.protocol !== "https:" && !(local && url.protocol === "http:")) throw new Error("The address must start with https://.");
  return url;
}

async function fetchJson(url: URL, signal: AbortSignal): Promise<JsonObject> {
  const timeout = AbortSignal.timeout(TIMEOUT);
  let response: Response;
  let body: string;
  try {
    response = await fetch(url, {
      credentials: "omit",
      referrerPolicy: "no-referrer",
      // After a key rotation, a cached copy would lack the new key.
      cache: "no-cache",
      signal: AbortSignal.any([signal, timeout]),
    });
    body = await response.text();
  } catch {
    if (timeout.aborted) throw new Error(`${url.host} did not answer within ${TIMEOUT / 1000} seconds.`);
    // The browser deliberately doesn't say which of the two it was.
    throw new Error(
      `${url.host} can't be reached or doesn't allow access from other websites. Open ${url.href} in a new tab and paste the JWK Set into the public key field.`,
    );
  }
  if (!response.ok) throw new Error(`${url.host} answered with status ${response.status}. Check the address.`);
  try {
    return parseObject(body);
  } catch {
    throw new Error("This address doesn't return a JSON object.");
  }
}

/** Says which key of a loaded set belongs to the token. */
export function describeKeyChoice(jwks: string, alg: Algorithm, kid: unknown): { ok: boolean; text: string } {
  const keys = parseObject(jwks).keys as Jwk[];
  const loaded = keys.length === 1 ? "1 key loaded." : `${keys.length} keys loaded.`;
  try {
    const key = selectJwk(keys, alg, kid);
    const name = key.kid === undefined ? "the only one that fits" : `“${key.kid}”`;
    return { ok: true, text: `${loaded} Using ${name}${kid === undefined ? "; the header has no kid" : ", the kid from the header"}.` };
  } catch (error) {
    return { ok: false, text: `${loaded} ${(error as Error).message}` };
  }
}
