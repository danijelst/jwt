import { describe, expect, test } from "bun:test";
import { ALGORITHMS, findAlgorithm } from "./algorithms.ts";
import { LANGUAGES } from "./snippets.ts";

for (const { name, code } of LANGUAGES) {
  describe(name, () => {
    test("accepts only the token's own algorithm", () => {
      for (const alg of ALGORITHMS) {
        const text = code({ alg, payload: {}, base64url: false });
        const named = ALGORITHMS.filter((a) => new RegExp(`(["']|SIG\\.)${a.name}\\b`).test(text));
        expect(named).toEqual([alg]);
      }
    });

    test("escapes the expected issuer and takes the first audience", () => {
      const text = code({ alg: findAlgorithm("HS256")!, payload: { iss: 'a"\\b\nc', aud: ["api", "other"] }, base64url: false });
      expect(text).toContain('"a\\"\\\\b\\nc"');
      expect(text).toContain('"api"');
      expect(text).not.toContain("other");
    });

    test("looks up the key at the JWKS URL, but never for a secret", () => {
      const jwksUrl = "https://example.com/keys";
      const input = { payload: {}, base64url: false, jwksUrl };
      const text = code({ ...input, alg: findAlgorithm("RS256")! });
      expect(text).toContain(`"${jwksUrl}"`);
      expect(text).not.toContain("JWT_PUBLIC_KEY");
      expect(code({ ...input, alg: findAlgorithm("HS256")! })).not.toContain(jwksUrl);
    });

    test("leaves out claims that are missing or not text", () => {
      const text = code({ alg: findAlgorithm("ES256")!, payload: { iss: 5, aud: [] }, base64url: false });
      expect(text).not.toMatch(/issuer|audience|undefined|false/i);
    });
  });
}
