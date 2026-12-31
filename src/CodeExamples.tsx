import { useState } from "react";
import { findAlgorithm } from "./jwt/algorithms.ts";
import { tryParseObject } from "./jwt/json.ts";
import { LANGUAGES } from "./jwt/snippets.ts";
import { headerOf } from "./jwt/token.ts";
import { CopyButton } from "./ui.tsx";
import type { Jwt } from "./useJwt.ts";

export function CodeExamples({ jwt }: { jwt: Jwt }) {
  const [selected, setSelected] = useState(0);
  const language = LANGUAGES[selected]!;
  const alg = findAlgorithm(jwt.alg);
  const hasKid = typeof headerOf(jwt.header).kid === "string";
  const jwksUrl = hasKid ? jwt.jwksUrl : undefined;
  const payload = tryParseObject(jwt.payload) ?? {};
  const input = alg && { alg, payload, base64url: jwt.keys.secret.base64url, jwksUrl };
  const unavailable = alg && language.unavailable?.(alg);
  const code = input && !unavailable && language.code(input);

  return (
    <section aria-labelledby="code-title" className="mt-12 border-t border-line pt-6">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1">
        <h2 id="code-title" className="text-lg font-bold">
          Verify in your code
        </h2>
        <div role="group" aria-label="Language" className="flex flex-wrap gap-x-5">
          {LANGUAGES.map(({ name }, i) => (
            <button
              key={name}
              className="tab"
              aria-pressed={i === selected}
              onClick={() => setSelected(i)}
            >
              {name}
            </button>
          ))}
        </div>
      </div>
      {input && code ? (
        <>
          <div className="flex flex-wrap items-start justify-between gap-3 pt-3">
            <div className="max-w-[70ch] text-sm text-soft">
              <p>
                {input.alg.family === "hmac" ? (
                  <>
                    Put your secret in the environment variable <Code>JWT_SECRET</Code>.
                  </>
                ) : jwksUrl ? (
                  <>The code loads the public key from your JWKS URL and picks it by the token's kid.</>
                ) : (
                  <>
                    {jwt.jwksUrl && "This token has no kid to look up a key by, so the code uses one fixed key. "}
                    Put your public key as PEM (“BEGIN PUBLIC KEY”) in the {language.keyConstant ? "constant" : "environment variable"}{" "}
                    <Code>{language.keyConstant ?? "JWT_PUBLIC_KEY"}</Code>.
                  </>
                )}{" "}
                The code accepts only {input.alg.name} and rejects tokens without <Code>exp</Code>.
              </p>
              {language.note && <p className="mt-1 text-ink">{language.note}</p>}
              <p className="mt-1">
                Install: <Code>{language.install(input)}</Code>
              </p>
            </div>
            <CopyButton text={code} label="Copy code" />
          </div>
          <pre
            tabIndex={0}
            role="region"
            aria-label="Code example"
            className="well mt-3 overflow-x-auto p-3 font-mono text-sm leading-relaxed [font-stretch:75%] [font-variant-ligatures:none]"
          >
            {code}
          </pre>
        </>
      ) : (
        <p className="mt-3 max-w-[70ch] text-soft">
          {unavailable ??
            (jwt.alg === "none"
              ? "With “none” there is no signature to verify. Your server should reject this token."
              : "Choose an algorithm in the header to see the code.")}
        </p>
      )}
    </section>
  );
}

function Code({ children }: { children: string }) {
  return <code className="font-mono text-ink wrap-anywhere [font-stretch:75%]">{children}</code>;
}
