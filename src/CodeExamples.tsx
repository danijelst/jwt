import { useState } from "react";
import { CopyButton } from "./App.tsx";
import { findAlgorithm } from "./jwt/algorithms.ts";
import { tryParseObject } from "./jwt/json.ts";
import { LANGUAGES } from "./jwt/snippets.ts";
import { headerOf } from "./jwt/token.ts";
import type { Jwt } from "./useJwt.ts";

export function CodeExamples({ jwt }: { jwt: Jwt }) {
  const [selected, setSelected] = useState(0);
  const language = LANGUAGES[selected]!;
  const alg = findAlgorithm(jwt.alg);
  const hasKid = typeof headerOf(jwt.header).kid === "string";
  const jwksUrl = hasKid ? jwt.jwksUrl : undefined;
  const payload = tryParseObject(jwt.payload) ?? {};
  const code = alg && language.code({ alg, payload, base64url: jwt.keys.secret.base64url, jwksUrl });

  return (
    <section aria-labelledby="code-title" className="mt-6 overflow-hidden rounded-md bg-sheet">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line p-3">
        <h2 id="code-title" className="text-lg font-bold">
          Verify in your code
        </h2>
        <div role="group" aria-label="Language" className="flex flex-wrap gap-2">
          {LANGUAGES.map(({ name }, i) => (
            <button
              key={name}
              className="button aria-pressed:border-ink aria-pressed:bg-ink aria-pressed:text-sheet"
              aria-pressed={i === selected}
              onClick={() => setSelected(i)}
            >
              {name}
            </button>
          ))}
        </div>
      </div>
      {alg && code ? (
        <>
          <div className="flex flex-wrap items-start justify-between gap-3 px-3 pt-3">
            <div className="max-w-[70ch] text-sm text-soft">
              <p>
                {alg.family === "hmac" ? (
                  <>
                    Put your secret in the environment variable <Code>JWT_SECRET</Code>.
                  </>
                ) : jwksUrl ? (
                  <>The code loads the public key from your JWKS URL and picks it by the token's kid.</>
                ) : (
                  <>
                    {jwt.jwksUrl && "This token has no kid to look up a key by, so the code uses one fixed key. "}
                    Put your public key as PEM (“BEGIN PUBLIC KEY”) in the environment variable <Code>JWT_PUBLIC_KEY</Code>.
                  </>
                )}{" "}
                The code accepts only {alg.name} and rejects tokens without <Code>exp</Code>.
              </p>
              <p className="mt-1">
                Install: <Code>{language.install}</Code>
              </p>
            </div>
            <CopyButton text={code} label="Copy code" />
          </div>
          <pre
            tabIndex={0}
            role="region"
            aria-label="Code example"
            className="overflow-x-auto p-3 font-mono text-sm leading-relaxed [font-stretch:75%] [font-variant-ligatures:none]"
          >
            {code}
          </pre>
        </>
      ) : (
        <p className="p-3 text-soft">
          {jwt.alg === "none"
            ? "With “none” there is no signature to verify. Your server should reject this token."
            : "Choose an algorithm in the header to see the code."}
        </p>
      )}
    </section>
  );
}

function Code({ children }: { children: string }) {
  return <code className="font-mono text-ink wrap-anywhere [font-stretch:75%]">{children}</code>;
}
