import { useEffect, useState, type ReactNode } from "react";
import { ALGORITHMS, findAlgorithm, type Algorithm } from "./jwt/algorithms.ts";
import { checkValidity, describeClaims, type Validity } from "./jwt/claims.ts";
import { tryParseObject } from "./jwt/json.ts";
import type { HmacSecret } from "./jwt/keys.ts";
import type { Verdict } from "./jwt/token.ts";
import { InstallButton } from "./install.tsx";
import { findWarnings, secretLength, type Warning } from "./jwt/warnings.ts";
import { JwksLoader } from "./JwksLoader.tsx";
import { JsonText, OverlayEditor } from "./OverlayEditor.tsx";
import { useJwt, type Jwt } from "./useJwt.ts";

const SIGNATURE_COLOR = { valid: "bg-valid", invalid: "bg-broken", unsigned: "bg-broken", "missing-key": "bg-open", error: "bg-open" };

export function App() {
  const jwt = useJwt();
  const now = useNow();
  const signatureColor = jwt.verdict ? SIGNATURE_COLOR[jwt.verdict.state] : "bg-open";
  const header = tryParseObject(jwt.header);
  const payload = tryParseObject(jwt.payload);
  const warnings = jwt.token && header && payload ? findWarnings(header, payload, jwt.keys.secret, now) : [];

  return (
    <div className="mx-auto max-w-[96rem] px-4 pb-12 sm:px-8">
      <header className="flex flex-wrap items-end justify-between gap-x-8 gap-y-4 py-6">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">JWT Debugger</h1>
          <p className="mt-1 max-w-[60ch] text-soft">
            Paste a token or edit its parts. Tokens and keys never leave your browser.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button className="button" onClick={jwt.loadExample}>
            Load example
          </button>
          <button className="button" onClick={jwt.clear}>
            Clear all
          </button>
          <CopyButton text={jwt.token} label="Copy token" />
          <InstallButton />
        </div>
      </header>

      <main>
        <section aria-label="Token" className="overflow-hidden rounded-md bg-sheet">
          <OverlayEditor
            id="token"
            label="JSON Web Token"
            value={jwt.token}
            onChange={jwt.setToken}
            className="token min-h-32"
            placeholder="Paste a token here"
            describedBy="result"
          >
            <TokenText token={jwt.token} signatureColor={signatureColor} />
          </OverlayEditor>
          <Result verdict={jwt.verdict} validity={payload && checkValidity(payload, now)} />
          <Warnings warnings={warnings} />
        </section>

        <div className="mt-6 grid items-start gap-6 lg:grid-cols-[minmax(0,4fr)_minmax(0,5fr)_minmax(0,4fr)]">
          <Panel title="Header" color="bg-head" copy={jwt.header}>
            <AlgorithmSelect jwt={jwt} />
            <JsonEditor id="header" label="Header as JSON" value={jwt.header} onChange={jwt.setHeader} problem={jwt.headerProblem} />
          </Panel>

          <Panel title="Payload" color="bg-body" copy={jwt.payload}>
            <JsonEditor id="payload" label="Payload as JSON" value={jwt.payload} onChange={jwt.setPayload} problem={jwt.payloadProblem} />
            <Claims jwt={jwt} now={now} />
          </Panel>

          <Panel title="Signature" color={signatureColor}>
            <KeyFields jwt={jwt} />
          </Panel>
        </div>

        <aside className="mt-10 max-w-[70ch] text-soft">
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

function useNow(): number {
  const [now, setNow] = useState(() => Date.now() / 1000);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

function TokenText({ token, signatureColor }: { token: string; signatureColor: string }) {
  const colors = ["bg-head", "bg-body", signatureColor];
  return token.split(".").map((part, i) => (
    <span key={i}>
      {i > 0 && "."}
      <span className={`segment ${colors[i] ?? "bg-open"}`}>{part}</span>
    </span>
  ));
}

function Result({ verdict, validity }: { verdict: Verdict | null; validity: Validity | null }) {
  let text = "No token yet";
  let color = "bg-open";
  if (verdict) {
    color = SIGNATURE_COLOR[verdict.state];
    if (verdict.state === "valid") text = "Signature valid";
    else if (verdict.state === "invalid") text = "Signature invalid: the key or the content doesn't match";
    else if (verdict.state === "unsigned") text = "Not signed: no server may trust this token";
    else text = verdict.message;
  }
  const late = validity && validity.state !== "active" && validity.state !== "no-expiry";
  return (
    <div id="result" className="flex flex-wrap font-medium">
      <p role="status" className={`grow px-3 py-3 text-white ${color}`}>
        {text}
      </p>
      {verdict && validity && (
        <p className={`px-3 py-3 ${late ? "bg-broken text-white" : "text-ink"}`}>{validity.message}</p>
      )}
    </div>
  );
}

function Warnings({ warnings }: { warnings: Warning[] }) {
  if (warnings.length === 0) return null;
  return (
    <div className="px-3 py-4">
      <h2 className="font-bold">Security notes</h2>
      <ul className="mt-2 grid gap-x-8 gap-y-3 md:grid-cols-2">
        {warnings.map((warning) => (
          <li key={warning.title} className="text-sm">
            <span className="block font-bold text-alert wrap-anywhere">{warning.title}</span>
            {warning.detail}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Panel({ title, color, copy, children }: { title: string; color: string; copy?: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="overflow-hidden rounded-md bg-sheet">
      <div className={`flex min-h-12 items-center justify-between px-3 text-white ${color}`}>
        <h2 className="text-lg font-bold">{title}</h2>
        {copy !== undefined && <CopyButton text={copy} label="Copy" name={`Copy ${title.toLowerCase()}`} plain />}
      </div>
      {children}
    </section>
  );
}

function CopyButton({ text, label, name, plain }: { text: string; label: string; name?: string; plain?: boolean }) {
  const [state, setState] = useState<"idle" | "done" | "failed">("idle");
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setState("done");
    } catch {
      setState("failed");
    }
    setTimeout(() => setState("idle"), 1800);
  }
  const style = plain ? "min-h-10 px-2 text-sm font-medium underline underline-offset-4 disabled:opacity-60" : "button disabled:opacity-60";
  return (
    <button className={style} onClick={copy} disabled={!text} aria-label={state === "idle" ? name : undefined}>
      <span aria-live="polite">{state === "done" ? "Copied" : state === "failed" ? "Copying blocked" : label}</span>
    </button>
  );
}

function JsonEditor(props: { id: string; label: string; value: string; onChange: (v: string) => void; problem?: string }) {
  const { id, label, value, onChange, problem } = props;
  return (
    <>
      <OverlayEditor
        id={id}
        label={label}
        value={value}
        onChange={onChange}
        className="min-h-32 leading-relaxed"
        placeholder="{ }"
        describedBy={`${id}-problem`}
        invalid={!!problem}
      >
        <JsonText text={value} />
      </OverlayEditor>
      <Problem id={`${id}-problem`} text={problem && `${problem} The token stays unchanged until this is fixed.`} />
    </>
  );
}

function Problem({ id, text }: { id?: string; text?: string }) {
  return (
    <div id={id} aria-live="polite">
      {text && <p className="px-3 pb-3 text-sm font-medium text-alert">{text}</p>}
    </div>
  );
}

function AlgorithmSelect({ jwt }: { jwt: Jwt }) {
  const current = findAlgorithm(jwt.alg);
  const known = current || jwt.alg === "none";
  return (
    <div className="border-b border-line p-3">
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

function Claims({ jwt, now }: { jwt: Jwt; now: number }) {
  const payload = tryParseObject(jwt.payload);
  const claims = payload ? describeClaims(payload, now) : [];
  const seconds = Math.floor(now);
  return (
    <div className="border-t border-line p-3">
      <h3 className="font-bold">Claims</h3>
      <div className="mt-2 flex flex-wrap gap-2">
        <button className="button" onClick={() => jwt.setClaim("iat", seconds)}>
          Issued now
        </button>
        <button className="button" onClick={() => jwt.setClaim("exp", seconds + 3600)}>
          Expires in 1 hour
        </button>
        <button className="button" onClick={() => jwt.setClaim("exp", seconds - 3600)}>
          Expired
        </button>
      </div>
      {claims.length > 0 && (
        <dl className="mt-3 divide-y divide-line">
          {claims.map((claim) => (
            <div key={claim.name} className="grid grid-cols-[minmax(4rem,1fr)_3fr] gap-x-3 py-2 text-sm">
              <dt className="font-bold wrap-anywhere">{claim.name}</dt>
              <dd className="min-w-0">
                {claim.meaning && <span className="block text-soft">{claim.meaning}</span>}
                <span className="wrap-anywhere">{claim.value}</span>
                {claim.problem && <span className="block font-medium text-alert">{claim.problem}</span>}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

function KeyFields({ jwt }: { jwt: Jwt }) {
  const alg = findAlgorithm(jwt.alg);
  if (!alg) {
    return (
      <p className="p-3 text-soft">
        {jwt.alg === "none" ? "With “none” there is no signature and no key." : "Choose an algorithm in the header."}
      </p>
    );
  }
  return (
    <div className="flex flex-col gap-4 p-3">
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
          <p className="mt-1 text-sm text-alert">
            Too short: {length} of at least {min} bytes
          </p>
        )}
      </div>
      <label className="flex min-h-10 items-center gap-2 text-sm">
        <input
          type="checkbox"
          className="size-5 accent-head"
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
