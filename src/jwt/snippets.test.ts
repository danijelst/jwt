import { describe, expect, test } from "bun:test";
import { ALGORITHMS, findAlgorithm } from "./algorithms.ts";
import { LANGUAGES } from "./snippets.ts";

const byName = (name: string) => LANGUAGES.find((l) => l.name === name)!;

test("React has no example that would put a secret into the browser", () => {
  const without = ALGORITHMS.filter((alg) => byName("React").unavailable?.(alg)).map((alg) => alg.name);
  expect(without).toEqual(["HS256", "HS384", "HS512"]);
});

test("writes control characters the way Rust expects", () => {
  const text = byName("Rust").code({ alg: findAlgorithm("RS256")!, payload: { iss: "\b\f\u0001\n\\u0041" }, base64url: false });
  expect(text).toContain(String.raw`"\u{8}\u{c}\u{0001}\n\\u0041"`);
});

for (const { name, code, unavailable } of LANGUAGES) {
  describe(name, () => {
    test("accepts only the token's own algorithm", () => {
      for (const alg of ALGORITHMS.filter((a) => !unavailable?.(a))) {
        const text = code({ alg, payload: {}, base64url: false });
        const named = ALGORITHMS.filter((a) => new RegExp(`(["']|SIG\\.|Algorithm::)${a.name}\\b`).test(text));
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
      expect(text).not.toContain("PUBLIC_KEY");
      const HS256 = findAlgorithm("HS256")!;
      if (!unavailable?.(HS256)) expect(code({ ...input, alg: HS256 })).not.toContain(jwksUrl);
    });

    test("leaves out claims that are missing or not text", () => {
      const text = code({ alg: findAlgorithm("ES256")!, payload: { iss: 5, aud: [] }, base64url: false });
      expect(text).not.toMatch(/issuer|audience|undefined|^false$/im);
    });
  });
}
