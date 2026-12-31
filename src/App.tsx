import { useEffect, useState } from "react";
import { ClaimsForm } from "./ClaimsForm.tsx";
import { ALGORITHMS, findAlgorithm, type Algorithm } from "./jwt/algorithms.ts";
import { checkValidity, type Validity } from "./jwt/claims.ts";
import { tryParseObject } from "./jwt/json.ts";
import type { HmacSecret } from "./jwt/keys.ts";
import type { Verdict } from "./jwt/token.ts";
import { InstallButton } from "./install.tsx";
import { findWarnings, secretLength, type Warning } from "./jwt/warnings.ts";
import { JwksLoader } from "./JwksLoader.tsx";
import { JwkSetBuilder } from "./JwkSetBuilder.tsx";
import { JsonText, OverlayEditor } from "./OverlayEditor.tsx";
import { ThemeSelect } from "./theme.tsx";
import { useJwt, type Jwt } from "./useJwt.ts";
import { EncryptedParts, EncryptedResult, useJwe } from "./Encrypted.tsx";
import { CodeExamples } from "./CodeExamples.tsx";
import { CopyButton, isWide, Parts, Result, Tabs, type Outcome } from "./ui.tsx";

const OUTCOME: Record<Verdict["state"], Outcome> = {
  valid: "good",
  invalid: "bad",
  unsigned: "bad",
  "missing-key": "open",
  error: "open",
};
const SIGNED_COLORS = ["text-head", "text-body", "text-soft"];
const ENCRYPTED_COLORS = ["text-head", "text-soft", "text-soft", "text-body", "text-soft"];

export function App() {
  const jwt = useJwt();
  const jwe = useJwe(jwt.token);
  const now = useNow();
  const header = tryParseObject(jwt.header);
  const payload = tryParseObject(jwt.payload);
  const warnings = jwt.token && header && payload ? findWarnings(header, payload, jwt.keys.secret, now) : [];

  return (
    <div className="mx-auto max-w-[84rem] px-4 pb-16 sm:px-8">
      <header className="grid grid-cols-[1fr_auto] items-center gap-x-2 py-4 lg:grid-cols-[1fr_auto_auto] lg:py-6">
        <h1 className="text-xl font-bold tracking-tight">JWT Debugger</h1>
        <p className="text-sm text-soft max-lg:col-span-2 max-lg:mt-1 lg:row-start-2">
          Paste a token or edit its parts. Tokens and keys never leave your browser.
        </p>
        <div className="flex flex-wrap gap-2 max-lg:col-span-2 max-lg:mt-3 lg:col-start-2 lg:row-span-2 lg:row-start-1">
          <button className="button" onClick={jwt.loadExample}>
            Example
          </button>
          <button className="button" onClick={() => void jwe.loadExample().then(jwt.setToken)}>
            Encrypted example
          </button>
          <button
            className="button"
            onClick={() => {
              jwt.clear();
              jwe.clear();
            }}
          >
            Clear
          </button>
          <InstallButton />
        </div>
        <div className="col-start-2 row-start-1 lg:col-start-3 lg:row-span-2">
          <ThemeSelect />
        </div>
      </header>

      <main>
        <div className="grid items-start gap-x-12 gap-y-6 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
          <section aria-label="Token" className="bench-token flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <h2 className="text-lg leading-snug font-bold">Token</h2>
              <CopyButton text={jwt.token} label="Copy" name="Copy token" plain />
            </div>
            <div className="well token-well">
              <OverlayEditor
                id="token"
                label="JSON Web Token"
                value={jwt.token}
                onChange={jwt.setToken}
                className="token min-h-24 lg:min-h-40"
                placeholder="Paste a token, or text that contains one"
                describedBy="result"
              >
                <TokenText token={jwt.token} colors={jwe.encrypted ? ENCRYPTED_COLORS : SIGNED_COLORS} />
              </OverlayEditor>
            </div>
            {jwe.encrypted ? (
              <EncryptedResult jwe={jwe} now={now} />
            ) : (
              <SignatureResult verdict={jwt.verdict} validity={payload && checkValidity(payload, now)} />
            )}
            <Warnings warnings={warnings} />
          </section>

          <div className="min-w-0">
            {jwe.encrypted && <EncryptedParts jwe={jwe} header={jwt.header} openToken={jwt.setToken} />}
            <div hidden={jwe.encrypted}>
              <Parts
                initial="payload"
                parts={[
                  {
                    id: "header",
                    title: "Header",
                    line: "border-head",
                    note: "Says which algorithm signed the token.",
                    copy: jwt.header,
                    problem: !!jwt.headerProblem,
                    content: (
                      <div className="grid items-start gap-4 sm:grid-cols-2">
                        <AlgorithmSelect jwt={jwt} />
                        <JsonEditor id="header" label="Header as JSON" value={jwt.header} onChange={jwt.setHeader} problem={jwt.headerProblem} />
                      </div>
                    ),
                  },
                  {
                    id: "payload",
                    title: "Payload",
                    line: "border-body",
                    note: "Carries the claims. Anyone can read them.",
                    copy: jwt.payload,
                    problem: !!jwt.payloadProblem,
                    content: <PayloadEditor jwt={jwt} now={now} />,
                  },
                  {
                    id: "signature",
                    title: "Signature",
                    line: "border-edge",
                    note: "Shows whether someone changed the token.",
                    problem: !!jwt.signError,
                    content: <KeyFields jwt={jwt} />,
                  },
                ]}
              />
            </div>
          </div>
        </div>

        {!jwe.encrypted && (
          <>
            <CodeExamples jwt={jwt} />
            <JwkSetBuilder jwt={jwt} />
          </>
        )}

        <aside hidden={jwe.encrypted} className="mt-12 max-w-[70ch] border-t border-line pt-6 text-soft">
          <h2 className="text-lg font-bold text-ink">Signed does not mean encrypted</h2>
          <p className="mt-1">
            Anyone who has the token can read its header and payload, even without a key. Passwords and confidential data
            don't belong in it. The signature only shows whether someone changed the content. It's best to use test tokens
            here instead of real credentials.
          </p>
        </aside>
      </main>
    </div>
  );
}

/** Form and JSON edit the same text. Both stay mounted, so unfinished input survives a tab change. */
function PayloadEditor({ jwt, now }: { jwt: Jwt; now: number }) {
  const [view, setView] = useState(() => (isWide() ? "json" : "form"));
  return (
    <>
      <Tabs
        label="Edit the payload as"
        tabs={[
          { id: "form", label: "Form" },
          { id: "json", label: "JSON", problem: !!jwt.payloadProblem },
        ]}
        selected={view}
        onSelect={setView}
        prefix="payload"
        className="mb-3"
      />
      <div id="payload-form" role="tabpanel" aria-labelledby="payload-form-tab" hidden={view !== "form"}>
        <ClaimsForm payload={jwt.payload} onChange={jwt.setPayload} now={now} />
      </div>
      <div id="payload-json" role="tabpanel" aria-labelledby="payload-json-tab" hidden={view !== "json"}>
        <JsonEditor id="payload" label="Payload as JSON" value={jwt.payload} onChange={jwt.setPayload} problem={jwt.payloadProblem} />
      </div>
    </>
  );
}

function useNow(): number {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

function TokenText({ token, colors }: { token: string; colors: string[] }) {
  return token.split(".").map((part, i) => (
    <span key={i}>
      {i > 0 && "."}
      <span className={colors[i] ?? "text-soft"}>{part}</span>
    </span>
  ));
}

function SignatureResult({ verdict, validity }: { verdict: Verdict | null; validity: Validity | null }) {
  let text = "No token yet";
  if (verdict) {
    if (verdict.state === "valid") text = "Signature valid";
    else if (verdict.state === "invalid") text = "Signature invalid: the key or the content doesn't match";
    else if (verdict.state === "unsigned") text = "Not signed: no server may trust this token";
    else text = verdict.message;
  }
  return <Result text={text} outcome={verdict ? OUTCOME[verdict.state] : "open"} validity={verdict && validity} />;
}

function Warnings({ warnings }: { warnings: Warning[] }) {
  const [open] = useState(isWide);
  if (warnings.length === 0) return null;
  return (
    <details open={open} className="border-t border-line pt-1">
      <summary className="min-h-10 content-center font-bold">
        {warnings.length === 1 ? "1 security note" : `${warnings.length} security notes`}
      </summary>
      <ul className="space-y-3 pb-1">
        {warnings.map((warning) => (
          <li key={warning.title} className="text-sm text-soft">
            <span className="block font-bold text-ink wrap-anywhere">{warning.title}</span>
            {warning.detail}
          </li>
        ))}
      </ul>
    </details>
  );
}

function JsonEditor(props: { id: string; label: string; value: string; onChange: (v: string) => void; problem?: string }) {
  const { id, label, value, onChange, problem } = props;
  return (
    <div className="min-w-0">
      <div className="well">
        <OverlayEditor
          id={id}
          label={label}
          value={value}
          onChange={onChange}
          className="min-h-24 leading-relaxed"
          placeholder="{ }"
          describedBy={`${id}-problem`}
          invalid={!!problem}
        >
          <JsonText text={value} />
        </OverlayEditor>
      </div>
      <Problem id={`${id}-problem`} text={problem && `${problem} The token stays unchanged until this is fixed.`} />
    </div>
  );
}

function Problem({ id, text }: { id?: string; text?: string }) {
  return (
    <div id={id} aria-live="polite">
      {text && <p className="mt-2 text-sm font-medium text-broken">{text}</p>}
    </div>
  );
}

function AlgorithmSelect({ jwt }: { jwt: Jwt }) {
  const current = findAlgorithm(jwt.alg);
  const known = current || jwt.alg === "none";
  return (
    <div>
      <label htmlFor="alg" className="text-sm font-medium">
        Algorithm
      </label>
      <select id="alg" className="field mt-1" value={known ? String(jwt.alg) : ""} onChange={(e) => jwt.setAlg(e.target.value)}>
        {!known && (
          <option value="" disabled>
            Please choose
          </option>
        )}
        {ALGORITHMS.map((a) => (
          <option key={a.name} value={a.name}>
            {a.name} ({a.description})
          </option>
        ))}
        <option value="none">none (no signature)</option>
      </select>
    </div>
  );
}

function KeyFields({ jwt }: { jwt: Jwt }) {
  const alg = findAlgorithm(jwt.alg);
  if (!alg) {
    return (
      <p className="text-soft">
        {jwt.alg === "none" ? "With “none” there is no signature and no key." : "Choose an algorithm in the header."}
      </p>
    );
  }
  return (
    <div className="flex flex-col gap-4">
      {alg.family === "hmac" ? <SecretField jwt={jwt} alg={alg} /> : <KeyPairFields jwt={jwt} alg={alg} />}
      <Problem text={jwt.signError} />
    </div>
  );
}

function SecretField({ jwt, alg }: { jwt: Jwt; alg: Algorithm }) {
  const { secret } = jwt.keys;
  const length = secretLength(secret);
  const min = alg.minSecretBytes ?? 0;
  const change = (next: Partial<HmacSecret>) => jwt.setSigningKeys({ secret: { ...secret, ...next } });
  return (
    <>
      <div>
        <label htmlFor="secret" className="text-sm font-medium">
          Secret for signing and verifying
        </label>
        <textarea
          id="secret"
          className="field mt-1 min-h-24 font-mono [font-stretch:75%]"
          value={secret.text}
          onChange={(e) => change({ text: e.target.value })}
          spellCheck={false}
          autoComplete="off"
          autoCapitalize="off"
        />
        {length > 0 && length < min && (
          <p className="mt-1 text-sm font-medium">
            Too short: {length} of at least {min} bytes
          </p>
        )}
      </div>
      <label className="flex min-h-10 items-center gap-2 text-sm">
        <input
          type="checkbox"
          className="size-5 accent-ink"
          checked={secret.base64url}
          onChange={(e) => change({ base64url: e.target.checked })}
        />
        Secret is Base64URL-encoded
      </label>
      <button className="button self-start" onClick={jwt.generateKeys}>
        Generate random secret
      </button>
    </>
  );
}

function KeyPairFields({ jwt, alg }: { jwt: Jwt; alg: Algorithm }) {
  const field = (id: string, label: string, value: string, onChange: (value: string) => void) => (
    <div>
      <label htmlFor={id} className="text-sm font-medium">
        {label}
      </label>
      <textarea
        id={id}
        className="field mt-1 min-h-40 font-mono text-sm [font-stretch:75%]"
        placeholder="PEM or JWK"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        spellCheck={false}
        autoComplete="off"
        autoCapitalize="off"
      />
    </div>
  );
  return (
    <>
      <button className="button self-start" onClick={jwt.generateKeys}>
        Generate new key pair
      </button>
      <JwksLoader jwt={jwt} alg={alg} />
      {field("public-key", "Public key for verifying", jwt.keys.publicKey, jwt.setPublicKey)}
      {field("private-key", "Private key for signing", jwt.keys.privateKey, (privateKey) => jwt.setSigningKeys({ privateKey }))}
    </>
  );
}
