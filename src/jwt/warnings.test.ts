import { expect, test } from "bun:test";
import type { JsonObject } from "./json.ts";
import { findWarnings } from "./warnings.ts";

const NOW = 1_800_000_000;
const HOUR = 3_600;
const GOOD_SECRET = "x".repeat(32);

function titles(header: JsonObject, payload: JsonObject, text = GOOD_SECRET, base64url = false): string {
  return findWarnings(header, payload, { text, base64url }, NOW)
    .map((warning) => warning.title)
    .join("\n");
}
const HS256 = { alg: "HS256" };
const fresh = { iat: NOW, exp: NOW + HOUR };

test("a sound token has no warnings", () => {
  expect(titles(HS256, fresh)).toBe("");
  expect(titles({ alg: "RS256", kid: "a" }, fresh, "")).toBe("");
  expect(titles(HS256, { iat: NOW, exp: NOW + 24 * HOUR })).toBe("");
});

test("alg none in any spelling", () => {
  expect(titles({ alg: "none" }, fresh)).toContain("none");
  expect(titles({ alg: "nOnE" }, fresh)).toContain("none");
});

test("secret length counts decoded bytes and only for HMAC", () => {
  expect(titles(HS256, fresh, "x".repeat(31))).toBe("The secret is too short");
  expect(titles({ alg: "HS512" }, fresh)).toBe("The secret is too short");
  expect(titles(HS256, fresh, GOOD_SECRET, true)).toBe("The secret is too short");
  expect(titles({ alg: "RS256" }, fresh, "x")).toBe("");
  // Without a secret there is nothing to judge yet.
  expect(titles(HS256, fresh, "")).toBe("");
});

test("missing, distant and unusable expiry", () => {
  expect(titles(HS256, { iat: NOW })).toBe("“exp” is missing");
  expect(titles(HS256, { iat: NOW, exp: NOW + 30 * 24 * HOUR })).toBe("The token is valid for 30 days");
  expect(titles(HS256, { exp: NOW + 48 * HOUR })).toBe("The token is valid for 2 days");
  expect(titles(HS256, { nbf: NOW, exp: NOW + 48 * HOUR })).toBe("The token is valid for 2 days");
  expect(titles(HS256, { iat: NOW, exp: NOW * 1000 })).toBe("The expiry is not a usable date");
});

test("iat in the future, with tolerance for clock skew", () => {
  expect(titles(HS256, { iat: NOW + 30, exp: NOW + HOUR })).toBe("");
  expect(titles(HS256, { iat: NOW + 600, exp: NOW + HOUR })).toContain("in the future");
});

test("keys supplied in the header", () => {
  expect(titles({ ...HS256, jku: "https://evil.example", jwk: {} }, fresh)).toContain("(jku, jwk)");
});

test("confidential claims", () => {
  expect(titles(HS256, { ...fresh, user_password: "x", apiKey: "y", name: "z" })).toContain("(user_password, apiKey)");
});
