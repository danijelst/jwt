import { afterEach, beforeEach, expect, spyOn, test, type Mock } from "bun:test";
import * as jose from "jose";
import { findAlgorithm } from "./algorithms.ts";
import { describeKeyChoice, loadJwks } from "./jwks.ts";
import { signToken, verifyToken, type Keys } from "./token.ts";

const URL_ = "https://example.com/keys";
const signal = new AbortController().signal;
const RS256 = findAlgorithm("RS256")!;
const noKeys: Keys = { secret: { text: "", base64url: false }, privateKey: "", publicKey: "" };

let fetchMock: Mock<typeof fetch>;
beforeEach(() => void (fetchMock = spyOn(globalThis, "fetch")));
afterEach(() => fetchMock.mockRestore());
/** Answers each address with its body, everything else with 404. */
const serve = (pages: Record<string, string>) =>
  fetchMock.mockImplementation((async (url: URL) => {
    const body = pages[url.href];
    return new Response(body ?? "", { status: body === undefined ? 404 : 200 });
  }) as never);

test("loads a JWK Set and verifies the token by kid", async () => {
  const pairs = await Promise.all([0, 1].map(() => jose.generateKeyPair("RS256", { extractable: true })));
  const keys = await Promise.all(pairs.map(async (p, i) => ({ ...(await jose.exportJWK(p.publicKey)), kid: `k${i}`, x5c: ["x"] })));
  serve({ [URL_]: JSON.stringify({ keys }) });
  const { text: publicKey } = await loadJwks(` ${URL_} `, signal);
  const privateKey = await jose.exportPKCS8(pairs[1]!.privateKey);
  const token = await signToken('{"alg":"RS256","kid":"k1"}', "{}", { ...noKeys, privateKey });
  expect(await verifyToken(token, { ...noKeys, publicKey })).toEqual({ state: "valid" });
  const wrong = await signToken('{"alg":"RS256","kid":"k0"}', "{}", { ...noKeys, privateKey });
  expect(await verifyToken(wrong, { ...noKeys, publicKey })).toEqual({ state: "invalid" });
  expect(fetchMock.mock.calls[0]![1]).toMatchObject({ credentials: "omit", referrerPolicy: "no-referrer" });
});

test("finds the JWK Set through the discovery document", async () => {
  const set = '{"keys":[{"kty":"RSA","kid":"a"}]}';
  serve({
    "https://example.com/.well-known/openid-configuration": JSON.stringify({ jwks_uri: URL_ }),
    [URL_]: set,
  });
  for (const input of ["example.com", "https://example.com/", "https://example.com/.well-known/openid-configuration"]) {
    const { url, text } = await loadJwks(input, signal);
    expect(url).toBe(URL_);
    expect(JSON.parse(text)).toEqual(JSON.parse(set));
  }
});

test("explains why loading failed", async () => {
  const fails = (input: string, message: string) => expect(loadJwks(input, signal)).rejects.toThrow(message);
  serve({});
  await fails("", "web address");
  await fails("http://example.com/keys", "https://");
  expect(fetchMock).not.toHaveBeenCalled();
  await fails(URL_, "404");
  serve({ [URL_]: "<html>" });
  await fails(URL_, "JSON object");
  serve({ [URL_]: "{}" });
  await fails(URL_, "neither");
  serve({ [URL_]: '{"keys":[null]}' });
  await fails(URL_, "empty");
  serve({ [URL_]: '{"jwks_uri":"http://example.com/keys"}' });
  await fails(URL_, "https://");
  fetchMock.mockImplementation((async () => Promise.reject(new TypeError("Failed to fetch"))) as never);
  await fails(URL_, "paste");
});

test("says which key is used", () => {
  const set = (...keys: object[]) => JSON.stringify({ keys: keys.map((key) => ({ kty: "RSA", ...key })) });
  const ab = set({ kid: "a" }, { kid: "b" });
  expect(describeKeyChoice(ab, RS256, "b")).toEqual({ ok: true, text: "2 keys loaded. Using “b”, the kid from the header." });
  expect(describeKeyChoice(ab, RS256, "c")).toMatchObject({ ok: false, text: expect.stringContaining("no key with the kid") });
  expect(describeKeyChoice(ab, RS256, undefined)).toMatchObject({ ok: false, text: expect.stringContaining("no kid") });
  // Without a kid, a key for encryption or another algorithm is not a candidate.
  const one = set({ kid: "a" }, { kid: "b", use: "enc" }, { kid: "c", alg: "PS256" }, { kid: "d", kty: "EC" });
  expect(describeKeyChoice(one, RS256, undefined)).toEqual({ ok: true, text: "4 keys loaded. Using “a”; the header has no kid." });
  // RFC 7517 allows the same kid for different key types.
  expect(describeKeyChoice(set({ kid: "a", kty: "EC" }, { kid: "a" }), RS256, "a").ok).toBe(true);
});
