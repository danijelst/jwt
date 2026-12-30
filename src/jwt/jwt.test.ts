import { describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import * as jose from "jose";
import { ALGORITHMS } from "./algorithms.ts";
import { checkValidity, describeClaims } from "./claims.ts";
import { minifyJson, prettyJson, setField } from "./json.ts";
import { generateKeyPair, generateSecret, secretBytes } from "./keys.ts";
import { cleanToken, decodeToken, signToken, verifyToken, type Keys } from "./token.ts";

const noKeys: Keys = { secret: { text: "", base64url: false }, privateKey: "", publicKey: "" };
const withSecret = (text: string, base64url = false): Keys => ({ ...noKeys, secret: { text, base64url } });
const header = (alg: string, extra = {}) => JSON.stringify({ alg, typ: "JWT", ...extra });

// Beispiel aus RFC 7515, Anhang A.1
const RFC_TOKEN =
  "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RFC_SECRET = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";

test("prüft das Beispiel aus RFC 7515", async () => {
  expect(await verifyToken(RFC_TOKEN, withSecret(RFC_SECRET, true))).toEqual({ state: "valid" });
  expect(await verifyToken(RFC_TOKEN, withSecret(RFC_SECRET))).toEqual({ state: "invalid" });
});

describe("Zusammenspiel mit jose", () => {
  for (const alg of ALGORITHMS) {
    test(alg.name, async () => {
      const keys: Keys =
        alg.family === "hmac" ? { ...noKeys, secret: generateSecret(alg) } : { ...noKeys, ...(await generateKeyPair(alg)) };
      const [signKey, verifyKey] =
        alg.family === "hmac"
          ? [secretBytes(keys.secret), secretBytes(keys.secret)]
          : [await jose.importPKCS8(keys.privateKey, alg.name), await jose.importSPKI(keys.publicKey, alg.name)];

      const ours = await signToken(header(alg.name), '{"sub":"Jürgen 🔑"}', keys);
      const read = await jose.jwtVerify(ours, verifyKey);
      expect(read.payload.sub).toBe("Jürgen 🔑");

      const theirs = await new jose.SignJWT({ a: 1 }).setProtectedHeader({ alg: alg.name }).sign(signKey);
      expect(await verifyToken(theirs, keys)).toEqual({ state: "valid" });

      const [h, , s] = theirs.split(".");
      const forged = `${h}.${btoa('{"a":2}').replace(/=+$/, "")}.${s}`;
      expect(await verifyToken(forged, keys)).toEqual({ state: "invalid" });
    });
  }
});

describe("Schlüsselformate", () => {
  test("PKCS#1", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: { type: "pkcs1", format: "pem" },
      publicKeyEncoding: { type: "pkcs1", format: "pem" },
    });
    const keys = { ...noKeys, privateKey, publicKey };
    expect(await verifyToken(await signToken(header("RS256"), "{}", keys), keys)).toEqual({ state: "valid" });
  });

  test("JWK und JWK Set mit kid", async () => {
    const { privateKey, publicKey } = await jose.generateKeyPair("ES256", { extractable: true });
    const other = await jose.exportJWK((await jose.generateKeyPair("ES256", { extractable: true })).publicKey);
    const jwk = { ...(await jose.exportJWK(publicKey)), use: "sig", alg: "ES256", kid: "b" };
    const keys = {
      ...noKeys,
      privateKey: JSON.stringify(await jose.exportJWK(privateKey)),
      publicKey: JSON.stringify({ keys: [{ ...other, kid: "a" }, jwk] }),
    };
    const token = await signToken(header("ES256", { kid: "b" }), "{}", keys);
    expect(await verifyToken(token, keys)).toEqual({ state: "valid" });
    expect(await verifyToken(token, { ...keys, publicKey: JSON.stringify(jwk) })).toEqual({ state: "valid" });
    const unknown = await signToken(header("ES256", { kid: "c" }), "{}", keys);
    expect((await verifyToken(unknown, keys)).state).toBe("error");
  });

  test("vertauschte Schlüssel werden erklärt", async () => {
    const pair = await generateKeyPair(ALGORITHMS.find((a) => a.name === "ES256")!);
    const swapped = { ...noKeys, privateKey: pair.publicKey, publicKey: pair.privateKey };
    expect(signToken(header("ES256"), "{}", swapped)).rejects.toThrow("öffentlicher Schlüssel");
    const token = await signToken(header("ES256"), "{}", { ...noKeys, ...pair });
    expect(await verifyToken(token, swapped)).toMatchObject({ state: "error" });
    expect(signToken(header("RS256"), "{}", { ...noKeys, ...pair })).rejects.toThrow("passt nicht zu RS256");
  });
});

test("alg none gilt nie als gültig", async () => {
  const token = await signToken(header("none"), "{}", noKeys);
  expect(token.endsWith(".")).toBe(true);
  expect(await verifyToken(token, withSecret("x"))).toEqual({ state: "unsigned" });
});

test("ein öffentlicher Schlüssel dient nie als HMAC-Secret", async () => {
  const { publicKey } = await generateKeyPair(ALGORITHMS.find((a) => a.name === "RS256")!);
  const forged = await signToken(header("HS256"), "{}", withSecret(publicKey));
  expect((await verifyToken(forged, { ...noKeys, publicKey })).state).toBe("missing-key");
});

describe("Dekodieren", () => {
  test("nennt den Fehler", () => {
    expect(decodeToken("abc").error).toContain("drei Teile");
    expect(decodeToken("a.b.c.d.e").error).toContain("JWE");
    expect(decodeToken("ey$.e30.x").error).toContain("„$“");
    expect(decodeToken("W10.e30.x").error).toContain("JSON-Objekt");
  });
  test("entfernt Bearer und Umbrüche", () => {
    expect(cleanToken("Authorization: Bearer aa.\n bb.cc \n")).toBe("aa.bb.cc");
  });
});

describe("JSON", () => {
  const source = '{"id":12345678901234567890,"t":"a, {b}: \\"c\\"","l":[1,{}],"exp":1}';
  test("erhält große Zahlen und Zeichenketten", () => {
    expect(minifyJson(prettyJson(source))).toBe(source);
    expect(prettyJson('{"a":[],"b":{"c":1}}')).toBe('{\n  "a": [],\n  "b": {\n    "c": 1\n  }\n}');
  });
  test("setzt nur das gewünschte Feld", () => {
    expect(minifyJson(setField(source, "exp", 2))).toBe(source.replace('"exp":1', '"exp":2'));
    expect(minifyJson(setField(source, "l", 2))).toBe(source.replace("[1,{}]", "2"));
    expect(minifyJson(setField("{}", "exp", 2))).toBe('{"exp":2}');
    expect(minifyJson(setField('{"a":{"exp":1}}', "exp", 2))).toBe('{"a":{"exp":1},"exp":2}');
  });
});

describe("Laufzeit", () => {
  test("exp und nbf", () => {
    expect(checkValidity({ exp: 100 }, 100).state).toBe("expired");
    expect(checkValidity({ exp: 101 }, 100).state).toBe("active");
    expect(checkValidity({ nbf: 101 }, 100).state).toBe("not-yet");
    expect(checkValidity({ exp: "100" }, 100).state).toBe("unreadable");
    expect(checkValidity({}, 100).state).toBe("no-expiry");
  });
  test("erkennt Millisekunden", () => {
    expect(describeClaims({ exp: 1_800_000_000_000 }, 0)[0]!.problem).toContain("Millisekunden");
  });
});
