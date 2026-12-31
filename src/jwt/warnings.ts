import { findAlgorithm } from "./algorithms.ts";
import { duration, isTimestamp } from "./claims.ts";
import type { JsonObject } from "./json.ts";
import { secretBytes, type HmacSecret } from "./keys.ts";

export interface Warning {
  title: string;
  detail: string;
}

/** Longer than this is unusual for access tokens, which can't be revoked. */
const LONG_LIFETIME = 86_400;
const SENSITIVE = /passw(or)?d|passphrase|secret|api_?key|private_?key|credit_?card|card_?number|\bcvv\b|\bssn\b/i;
/** Header fields that tell the server which key to trust. */
const KEY_SOURCES = ["jku", "jwk", "x5u", "x5c"];

export function findWarnings(header: JsonObject, payload: JsonObject, secret: HmacSecret, now: number): Warning[] {
  const warnings: Warning[] = [];
  const add = (title: string, detail: string) => warnings.push({ title, detail });

  if (typeof header.alg === "string" && header.alg.toLowerCase() === "none") {
    add("“alg” is “none”", "Anyone can change the content without it being noticed. Servers must reject such tokens.");
  }

  const alg = findAlgorithm(header.alg);
  const length = secretLength(secret);
  if (alg?.minSecretBytes && length > 0 && length < alg.minSecretBytes) {
    add(
      "The secret is too short",
      `It has ${length} of at least ${alg.minSecretBytes} bytes for ${alg.name}. Short secrets can be guessed offline from a single token.`,
    );
  }

  const keySources = KEY_SOURCES.filter((name) => header[name] !== undefined);
  if (keySources.length > 0) {
    add(
      `The header brings its own key (${keySources.join(", ")})`,
      "An attacker can point this to their own key. Servers should only use keys they were configured with.",
    );
  }

  const { exp, nbf, iat } = payload;
  if (exp === undefined) {
    add("“exp” is missing", "The token never expires. A stolen one stays usable until the key is replaced.");
  } else if (typeof exp === "number" && !isTimestamp(exp)) {
    add("The expiry is not a usable date", "“exp” counts seconds since 1970. In milliseconds, the token stays valid for thousands of years.");
  } else if (isTimestamp(exp)) {
    const start = isTimestamp(iat) ? iat : isTimestamp(nbf) ? nbf : now;
    if (exp - start > LONG_LIFETIME) {
      add(
        `The token is valid for ${duration(exp - start)}`,
        "Access tokens usually last minutes to hours, because a stolen one works until it expires.",
      );
    }
  }
  // One minute of tolerance for clocks that are slightly off.
  if (isTimestamp(iat) && iat > now + 60) {
    add("The token was issued in the future", "Check “iat” and the clock of the server that issued the token.");
  }

  const sensitive = Object.keys(payload).filter((name) => SENSITIVE.test(name));
  if (sensitive.length > 0) {
    add(`The payload may contain confidential data (${sensitive.join(", ")})`, "Anyone who has the token can read it, even without a key.");
  }
  return warnings;
}

export function secretLength(secret: HmacSecret): number {
  try {
    return secretBytes(secret).length;
  } catch {
    return 0;
  }
}
