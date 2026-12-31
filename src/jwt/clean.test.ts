import { describe, expect, test } from "bun:test";
import { textToBase64Url } from "./base64url.ts";
import { cleanToken } from "./clean.ts";

const part = (value: unknown) => textToBase64Url(JSON.stringify(value));
const TOKEN = `${part({ alg: "HS256", typ: "JWT" })}.${part({ sub: "42", name: "Jane" })}.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk`;
const OTHER = `${part({ alg: "RS256" })}.${part({ sub: "7" })}.c2lnbmF0dXJl`;
const UNSIGNED = `${part({ alg: "none" })}.${part({ sub: "42" })}.`;
const JWE = `${part({ alg: "RSA-OAEP", enc: "A256GCM" })}.a2V5.aXYtaXYtaXY.Y2lwaGVydGV4dA.dGFn`;
const JWE_DIR = `${part({ alg: "dir", enc: "A256GCM" })}..aXYtaXYtaXY.Y2lwaGVydGV4dA.dGFn`;

const wrap = (token: string, separator: string) => token.match(/.{1,40}/g)!.join(separator);

describe("finds the token in", () => {
  const cases: [string, (token: string) => string][] = [
    ["a bearer value", (t) => `Bearer ${t}`],
    ["a lower-case bearer value", (t) => `  bearer   ${t}\n`],
    ["a URL-encoded bearer value", (t) => `Bearer%20${t}`],
    ["an Authorization header", (t) => `Authorization: Bearer ${t}`],
    ["an Authorization header without scheme", (t) => `Authorization: ${t}`],
    ["double quotes", (t) => `"${t}"`],
    ["single quotes with a comma", (t) => `'${t}',`],
    ["backticks", (t) => `\`${t}\``],
    ["a quoted bearer value", (t) => `"Bearer ${t}"`],
    ["a JSON response", (t) => JSON.stringify({ token_type: "Bearer", access_token: t, expires_in: 3600 }, null, 2)],
    ["JSON inside a string", (t) => JSON.stringify(JSON.stringify({ access_token: t }))],
    ["a curl command", (t) => `curl https://api.example.com/v1/me \\\n  -H 'Authorization: Bearer ${t}' \\\n  -H 'Accept: application/json'`],
    ["request headers", (t) => `Host: api.example.com\r\nAuthorization: Bearer ${t}\r\nAccept: application/json\r\n`],
    ["a redirect URL", (t) => `https://app.example.com/cb#id_token=${t}&state=abc`],
    ["a cookie", (t) => `Cookie: theme=dark; session=${t}; lang=en`],
    ["a sentence", (t) => `The token (${t}) no longer works.`],
    ["wrapped lines", (t) => wrap(t, "\n")],
    ["indented lines with Windows line breaks", (t) => wrap(t, "\r\n    ")],
    ["escaped line breaks", (t) => `"${wrap(t, "\\n")}"`],
    ["wrapped lines in quotes", (t) => `token = "${wrap(t, "\n")}"`],
    ["wrapped lines followed by another header", (t) => `Authorization: Bearer ${wrap(t, "\n ")}\nAccept: */*`],
    ["stray spaces", (t) => wrap(t, " ")],
  ];
  for (const [name, around] of cases) {
    test(name, () => {
      for (const token of [TOKEN, UNSIGNED, JWE, JWE_DIR]) expect(cleanToken(around(token))).toBe(token);
    });
  }
});

test("takes the first of several tokens", () => {
  expect(cleanToken(`${TOKEN}\n${OTHER}`)).toBe(TOKEN);
  expect(cleanToken(JSON.stringify({ access_token: TOKEN, id_token: OTHER }))).toBe(TOKEN);
});

test("drops the full stop after a token in a sentence", () => {
  expect(cleanToken(`Try this one: ${TOKEN}.`)).toBe(TOKEN);
});

test("skips dotted words that are not tokens", () => {
  expect(cleanToken(`www.example.com 10.0.0.1 ${TOKEN}`)).toBe(TOKEN);
});

test("finds a token whose header JSON is formatted", () => {
  const token = `${textToBase64Url('{\n  "alg": "HS256"\n}')}.${part({})}.c2ln`;
  expect(cleanToken(`Bearer ${token}`)).toBe(token);
});

describe("keeps mistakes visible", () => {
  const [head, body, signature] = TOKEN.split(".");
  const broken = {
    "a missing part": `${head}.${body}`,
    "an extra part": `${TOKEN}.abc`,
    "an extra dot": `${TOKEN}.`,
    "padding": `${TOKEN}=`,
    "plain Base64": `${head}.${body}.ab+/${signature}`,
    "a damaged header": `x${TOKEN}`,
    "text that is no token": "hello",
  };
  for (const [name, input] of Object.entries(broken)) {
    test(name, () => {
      expect(cleanToken(input)).toBe(input);
      expect(cleanToken(`Bearer ${input}`)).toBe(name === "an extra dot" ? TOKEN : input);
    });
  }
});

test("only quotes or whitespace leave nothing", () => {
  expect(cleanToken(" \n ")).toBe("");
  expect(cleanToken('""')).toBe("");
});
