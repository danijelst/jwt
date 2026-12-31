import { expect, test } from "bun:test";
import * as jose from "jose";
import { ALGORITHMS, findAlgorithm } from "./algorithms.ts";
import { addKeys, formatJwkSet, hasDuplicateKid, readPublicKeys, withKid } from "./jwkSet.ts";
import { generateKeyPair } from "./keys.ts";
import { signToken } from "./token.ts";

const RS256 = findAlgorithm("RS256")!;
const ES256 = findAlgorithm("ES256")!;
const PRIVATE_FIELDS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

for (const alg of ALGORITHMS.filter((a) => a.family !== "hmac")) {
  test(`${alg.name}: jose verifies a token with the created set`, async () => {
    const pair = await generateKeyPair(alg);
    const { entries } = await readPublicKeys(pair.publicKey, alg);
    // The private key alone leads to the same public key.
    expect((await readPublicKeys(pair.privateKey, alg)).entries).toEqual(entries);
    const set = JSON.parse(formatJwkSet(addKeys([], entries, undefined)));
    const [jwk] = set.keys;
    expect(jwk).toMatchObject({ use: "sig", alg: alg.name, kid: await jose.calculateJwkThumbprint(jwk) });
    for (const field of PRIVATE_FIELDS) expect(jwk).not.toHaveProperty(field);

    const keys = { ...pair, secret: { text: "", base64url: false } };
    const token = await signToken(JSON.stringify({ alg: alg.name, kid: jwk.kid }), '{"sub":"a"}', keys);
    const { payload } = await jose.jwtVerify(token, jose.createLocalJWKSet(set));
    expect(payload.sub).toBe("a");
  });
}

test("leaves private parts and secrets out of JWKs", async () => {
  const { privateKey } = await jose.generateKeyPair("RS256", { extractable: true });
  const rsa = { ...(await jose.exportJWK(privateKey)), kid: "a", key_ops: ["sign"], note: "internal" };
  const { entries } = await readPublicKeys(JSON.stringify(rsa), RS256);
  expect(Object.keys(entries[0]!.jwk).sort()).toEqual(["alg", "e", "kid", "kty", "n", "use"]);

  const secret = { kty: "oct", k: "c2VjcmV0", kid: "s" };
  await expect(readPublicKeys(JSON.stringify(secret), RS256)).rejects.toThrow("never be published");
  const mixed = await readPublicKeys(JSON.stringify({ keys: [secret, rsa, null, { kty: "EC", crv: "P-256", x: "x", y: "y" }] }), RS256);
  expect(mixed.skipped).toBe(3);
  expect(mixed.entries).toEqual(entries);
  await expect(readPublicKeys(JSON.stringify({ keys: [secret] }), RS256)).rejects.toThrow("no public key");
});

test("keeps what a JWK says about itself", async () => {
  const { publicKey } = await jose.generateKeyPair("RS256", { extractable: true });
  const jwk = await jose.exportJWK(publicKey);
  const read = async (extra: object, alg = RS256) => (await readPublicKeys(JSON.stringify({ ...jwk, ...extra }), alg)).entries[0]!.jwk;
  expect(await read({ alg: "PS512" })).toMatchObject({ alg: "PS512", use: "sig" });
  // An encryption key must not be turned into a signing key.
  expect(await read({ use: "enc" })).not.toHaveProperty("alg");
  expect(await read({ alg: "RSA-OAEP" })).not.toHaveProperty("use");
  expect(await read({}, ES256)).not.toHaveProperty("alg");
});

test("picks a kid and avoids duplicates", async () => {
  const read = async () => (await readPublicKeys((await generateKeyPair(ES256)).publicKey, ES256)).entries;
  const [a, b] = [await read(), await read()];
  const one = addKeys([], a, "header-kid");
  expect(one[0]!.jwk.kid).toBe("header-kid");
  expect(addKeys(one, a, "other")).toEqual(one);
  // The kid from the header belongs to the first key, so the second gets its thumbprint.
  const two = addKeys(one, b, "header-kid");
  expect(two[1]!.jwk.kid).toBe(b[0]!.id);
  expect(hasDuplicateKid(two, "header-kid")).toBe(false);
  expect(hasDuplicateKid([...one, { id: "x", jwk: { kid: "header-kid" } }], "header-kid")).toBe(true);
  expect(withKid(one[0]!.jwk, "")).not.toHaveProperty("kid");
});

test("explains why a key can't be read", async () => {
  await expect(readPublicKeys("hello", RS256)).rejects.toThrow("PEM or JWK");
  await expect(readPublicKeys("{", RS256)).rejects.toThrow("valid JSON");
  await expect(readPublicKeys('{"kty":"EC","crv":"secp256k1"}', ES256)).rejects.toThrow("not supported");
  await expect(readPublicKeys((await generateKeyPair(ES256)).publicKey, RS256)).rejects.toThrow("does not fit RS256");
});
