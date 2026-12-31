import { findAlgorithm } from "./algorithms.ts";
import { prettyJson } from "./json.ts";
import { generateKeyPair, generateSecret } from "./keys.ts";
import type { Keys } from "./token.ts";

/** The algorithm the page starts with. */
const DEFAULT_ALGORITHM = findAlgorithm("RS512")!;

export function exampleContent(now: number): { header: string; payload: string } {
  return {
    header: prettyJson(JSON.stringify({ alg: DEFAULT_ALGORITHM.name, typ: "JWT" })),
    payload: prettyJson(JSON.stringify({ sub: "1234567890", name: "Jane Doe", role: "admin", iat: now, exp: now + 3600 })),
  };
}

/**
 * All keys are new each time. They stay in place when a token is pasted, so with a
 * published key anyone could make tokens that show up as valid. The secret is there
 * for switching to HS*.
 */
export async function exampleKeys(): Promise<Keys> {
  return {
    ...(await generateKeyPair(DEFAULT_ALGORITHM)),
    // Used as plain text, so that a secret typed over it is read as plain text too.
    secret: { ...generateSecret(findAlgorithm("HS512")!), base64url: false },
  };
}
