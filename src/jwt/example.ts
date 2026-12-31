import { findAlgorithm } from "./algorithms.ts";
import { prettyJson } from "./json.ts";
import { generateKeyPair } from "./keys.ts";
import type { Keys } from "./token.ts";

/** The algorithm the page starts with. */
const DEFAULT_ALGORITHM = findAlgorithm("RS512")!;

export function exampleContent(now: number): { header: string; payload: string } {
  return {
    header: prettyJson(JSON.stringify({ alg: DEFAULT_ALGORITHM.name, typ: "JWT" })),
    payload: prettyJson(JSON.stringify({ sub: "1234567890", name: "Jane Doe", role: "admin", iat: now, exp: now + 3600 })),
  };
}

/** The key pair is new each time, so no private key is published with the page. The secret is there for switching to HS*. */
export async function exampleKeys(): Promise<Keys> {
  return {
    ...(await generateKeyPair(DEFAULT_ALGORITHM)),
    secret: { text: "example-secret-just-for-trying-it-out", base64url: false },
  };
}
