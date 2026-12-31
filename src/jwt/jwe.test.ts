import { describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import * as jose from "jose";
import { textToBase64Url } from "./base64url.ts";
import { decryptToken, encryptedExample, isEncrypted, keyNeededFor } from "./jwe.ts";
import { signToken } from "./token.ts";

const key = (text: string, base64url = false) => ({ text, base64url });
const SECRET_KEYS = { A128: 16, A192: 24, A256: 32 };
const CLAIMS = '{"sub":"Jürgen 🔑","id":12345678901234567890}';
const encrypt = (header: jose.CompactJWEHeaderParameters, by: CryptoKey | Uint8Array, text = CLAIMS) =>
  new jose.CompactEncrypt(new TextEncoder().encode(text)).setProtectedHeader(header).encrypt(by);

test("recognizes encrypted tokens, also with an empty key part", () => {
  expect(isEncrypted("a.b.c.d.e")).toBe(true);
  expect(isEncrypted("a..c.d.e")).toBe(true);
  expect(isEncrypted("a.b.c")).toBe(false);
  expect(isEncrypted("")).toBe(false);
});

// RFC 7516, appendix A.3
const RFC_TOKEN =
  "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ.AxY8DCtDaGlsbGljb3RoZQ.KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY.U0m_YmjN04DJvceFICbCVQ";
test("decrypts the example from RFC 7516", async () => {
  const decrypted = { state: "decrypted", kind: "text", text: "Live long and prosper." } as const;
  expect(await decryptToken(RFC_TOKEN, key("GawgguFyGrWKav7AX4VKUg", true))).toEqual(decrypted);
  expect(await decryptToken(RFC_TOKEN, key('{"kty":"oct","k":"GawgguFyGrWKav7AX4VKUg"}'))).toEqual(decrypted);
});

describe("algorithms", () => {
  const shared = (bytes: number) => crypto.getRandomValues(new Uint8Array(bytes));
  const claims = { state: "decrypted", kind: "claims", text: CLAIMS } as const;

  for (const [enc, bytes] of Object.entries({
    A128GCM: 16, A192GCM: 24, A256GCM: 32, "A128CBC-HS256": 32, "A192CBC-HS384": 48, "A256CBC-HS512": 64,
  })) {
    test(`dir with ${enc}`, async () => {
      const secret = shared(bytes);
      const token = await encrypt({ alg: "dir", enc }, secret);
      expect(await decryptToken(token, key(jose.base64url.encode(secret), true))).toEqual(claims);
    });
  }
  for (const [size, bytes] of Object.entries(SECRET_KEYS)) {
    for (const alg of [`${size}KW`, `${size}GCMKW`]) {
      test(alg, async () => {
        const secret = shared(bytes);
        const token = await encrypt({ alg, enc: "A256GCM" }, secret);
        expect(await decryptToken(token, key(jose.base64url.encode(secret), true))).toEqual(claims);
      });
    }
  }
  for (const alg of ["PBES2-HS256+A128KW", "PBES2-HS384+A192KW", "PBES2-HS512+A256KW"]) {
    test(alg, async () => {
      const token = await encrypt({ alg, enc: "A256GCM" }, new TextEncoder().encode("pässword"));
      expect(await decryptToken(token, key("pässword"))).toEqual(claims);
    });
  }
  const pairs: [string, jose.GenerateKeyPairOptions][] = [
    ...["RSA-OAEP", "RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512"].map((alg): [string, object] => [alg, {}]),
    ...["P-256", "P-384", "P-521", "X25519"].map((crv): [string, object] => ["ECDH-ES", { crv }]),
    ...["ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"].map((alg): [string, object] => [alg, { crv: "P-256" }]),
  ];
  for (const [alg, options] of pairs) {
    test(`${alg} ${options.crv ?? ""}`, async () => {
      const pair = await jose.generateKeyPair(alg, { ...options, extractable: true });
      const token = await encrypt({ alg, enc: "A256GCM" }, pair.publicKey);
      const jwk = { ...(await jose.exportJWK(pair.privateKey)), alg, use: "enc", key_ops: ["unwrapKey"], kid: "x" };
      expect(await decryptToken(token, key(await jose.exportPKCS8(pair.privateKey)))).toEqual(claims);
      expect(await decryptToken(token, key(JSON.stringify(jwk)))).toEqual(claims);
    });
  }
  test("compressed content", async () => {
    const secret = shared(32);
    const token = await encrypt({ alg: "dir", enc: "A256GCM", zip: "DEF" }, secret);
    expect(await decryptToken(token, key(jose.base64url.encode(secret), true))).toEqual(claims);
  });
});

describe("keys", () => {
  test("PKCS#1", async () => {
    const pem = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      privateKeyEncoding: { type: "pkcs1", format: "pem" },
      publicKeyEncoding: { type: "spki", format: "pem" },
    });
    const token = await encrypt({ alg: "RSA-OAEP", enc: "A256GCM" }, await jose.importSPKI(pem.publicKey, "RSA-OAEP"));
    expect(await decryptToken(token, key(pem.privateKey))).toMatchObject({ state: "decrypted" });
  });

  test("a JWK Set prefers the key for encryption", async () => {
    const pair = await jose.generateKeyPair("RSA-OAEP", { extractable: true });
    const other = await jose.generateKeyPair("RS256", { extractable: true });
    const keys = [
      { ...(await jose.exportJWK(other.privateKey)), use: "sig" },
      { ...(await jose.exportJWK(pair.privateKey)), use: "enc" },
    ];
    const token = await encrypt({ alg: "RSA-OAEP", enc: "A256GCM" }, pair.publicKey);
    expect(await decryptToken(token, key(JSON.stringify({ keys })))).toMatchObject({ state: "decrypted" });
  });

  test("a public key is explained", async () => {
    const pair = await jose.generateKeyPair("RSA-OAEP", { extractable: true });
    const token = await encrypt({ alg: "RSA-OAEP", enc: "A256GCM" }, pair.publicKey);
    for (const text of [await jose.exportSPKI(pair.publicKey), JSON.stringify(await jose.exportJWK(pair.publicKey))]) {
      expect(await decryptToken(token, key(text))).toEqual({
        state: "error",
        message: "This is a public key. Decrypting needs the private key.",
      });
    }
  });

  test("which key is needed", () => {
    expect(keyNeededFor({ alg: "dir", enc: "A128CBC-HS256" })).toEqual({ kind: "shared", bytes: 32 });
    expect(keyNeededFor({ alg: "A128KW", enc: "A256GCM" })).toEqual({ kind: "shared", bytes: 16 });
    expect(keyNeededFor({ alg: "PBES2-HS256+A128KW", enc: "A256GCM" })).toEqual({ kind: "password" });
    expect(keyNeededFor({ alg: "RSA-OAEP", enc: "A256GCM" })).toMatchObject({ kind: "private" });
  });
});

describe("problems are named", () => {
  const token = (header: object) => `${textToBase64Url(JSON.stringify(header))}.eA.eA.eA.eA`;
  const messageFor = async (header: object, text = "x") => {
    const result = await decryptToken(token(header), key(text));
    return "message" in result ? `${result.state}: ${result.message}` : result.state;
  };
  test("no key yet", async () => {
    expect(await messageFor({ alg: "RSA-OAEP", enc: "A256GCM" }, " ")).toBe("missing-key: Enter the private key to decrypt this token.");
    expect(await messageFor({ alg: "dir", enc: "A256GCM" }, "")).toBe("missing-key: Enter the shared key to decrypt this token.");
    expect(await messageFor({ alg: "PBES2-HS256+A128KW", enc: "A256GCM" }, "")).toBe("missing-key: Enter the password to decrypt this token.");
  });
  test("unsupported algorithms", async () => {
    expect(await messageFor({ alg: "RSA1_5", enc: "A256GCM" })).toContain("“RSA1_5” is outdated and insecure");
    expect(await messageFor({ alg: "toString", enc: "A256GCM" })).toContain("“toString” is not supported");
    expect(await messageFor({ alg: "dir", enc: "constructor" })).toContain("“constructor” is not supported");
    expect(await messageFor({ enc: "A256GCM" })).toContain("missing “alg”");
    expect(await messageFor({ alg: "dir" })).toContain("missing “enc”");
  });
  test("missing or unknown curve", async () => {
    expect(await messageFor({ alg: "ECDH-ES", enc: "A256GCM" })).toBe("error: The header is missing “epk”, the sender's public key.");
    expect(await messageFor({ alg: "ECDH-ES", enc: "A256GCM", epk: { crv: "X448" } })).toBe("error: The curve “X448” is not supported.");
  });
  test("key length", async () => {
    expect(await messageFor({ alg: "dir", enc: "A256GCM" }, "short")).toBe("error: The key must have exactly 32 bytes. This one has 5.");
  });
  test("broken header", async () => {
    expect(await decryptToken("abc.a.a.a.a", key("x"))).toMatchObject({ state: "error", message: expect.stringContaining("Header: ") });
  });
  test("a huge iteration count does not freeze the page", async () => {
    expect(await messageFor({ alg: "PBES2-HS256+A128KW", enc: "A256GCM", p2s: "AAAAAAAAAAAAAAAA", p2c: 1e12 })).toContain("iterations");
  });
  test("wrong key and changed token", async () => {
    const good = "GawgguFyGrWKav7AX4VKUg";
    expect((await decryptToken(RFC_TOKEN, key("AawgguFyGrWKav7AX4VKUg", true))).state).toBe("failed");
    expect((await decryptToken(RFC_TOKEN.replace(".KDlT", ".KDlU"), key(good, true))).state).toBe("failed");
  });
});

test("recognizes a signed token inside", async () => {
  const signed = await signToken('{"alg":"HS256"}', '{"sub":"1"}', { secret: key("s"), privateKey: "", publicKey: "" });
  const secret = new Uint8Array(32);
  const token = await encrypt({ alg: "dir", enc: "A256GCM", cty: "JWT" }, secret, signed);
  expect(await decryptToken(token, key(jose.base64url.encode(secret), true))).toEqual({ state: "decrypted", kind: "token", text: signed });
});

test("content that is not text", async () => {
  const token = await new jose.CompactEncrypt(Uint8Array.of(0xff, 0xfe)).setProtectedHeader({ alg: "dir", enc: "A128GCM" }).encrypt(new Uint8Array(16));
  expect(await decryptToken(token, key("A".repeat(22), true))).toEqual({ state: "decrypted", kind: "binary", text: "" });
});

test("the example can be decrypted", async () => {
  const { token, privateKey } = await encryptedExample();
  expect(await decryptToken(token, key(privateKey))).toMatchObject({ state: "decrypted", kind: "claims" });
});
