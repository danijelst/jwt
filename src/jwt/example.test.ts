import { expect, test } from "bun:test";
import { exampleContent, exampleKeys } from "./example.ts";
import { signToken, verifyToken } from "./token.ts";

test("the example is signed with RS512 and verifies with its own keys", async () => {
  const { header, payload } = exampleContent(1_700_000_000);
  const keys = await exampleKeys();
  expect(JSON.parse(header)).toEqual({ alg: "RS512", typ: "JWT" });
  expect(JSON.parse(payload)).toMatchObject({ iat: 1_700_000_000, exp: 1_700_003_600 });
  const token = await signToken(header, payload, keys);
  expect((await verifyToken(token, keys)).state).toBe("valid");
});

test("no example key is the same twice, so nobody can sign with it", async () => {
  const [a, b] = [await exampleKeys(), await exampleKeys()];
  expect(a.secret.text).not.toBe(b.secret.text);
  expect(a.privateKey).not.toBe(b.privateKey);
});
