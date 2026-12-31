import { useId, useState } from "react";
import { CopyButton } from "./App.tsx";
import { findAlgorithm } from "./jwt/algorithms.ts";
import { addKeys, formatJwkSet, hasDuplicateKid, readPublicKeys, withKid, type JwkSetEntry } from "./jwt/jwkSet.ts";
import { setField, tryParseObject } from "./jwt/json.ts";
import { headerOf } from "./jwt/token.ts";
import type { Jwt } from "./useJwt.ts";

/** Collects public keys from the signature panel into a JWK Set to publish. */
export function JwkSetBuilder({ jwt }: { jwt: Jwt }) {
  const [status, setStatus] = useState<{ text: string; failed?: boolean }>();
  const { jwkSet, setJwkSet } = jwt;
  const alg = findAlgorithm(jwt.alg);
  const usesKeyPair = alg !== undefined && alg.family !== "hmac";
  const source = jwt.keys.publicKey.trim() || jwt.keys.privateKey.trim();
  const headerKid = headerOf(jwt.header).kid;
  const json = formatJwkSet(jwkSet);

  async function add() {
    if (!alg) return;
    setStatus(undefined);
    try {
      const { entries, skipped } = await readPublicKeys(source, alg);
      const count = addKeys(jwkSet, entries, headerKid).length - jwkSet.length;
      setJwkSet((set) => addKeys(set, entries, headerKid));
      const added = count === 0 ? "Already in the set." : count === 1 ? "1 key added." : `${count} keys added.`;
      setStatus({ text: skipped ? `${added} ${skipped} left out: a secret, damaged or not supported.` : added });
    } catch (error) {
      setStatus({ text: (error as Error).message, failed: true });
    }
  }

  function download() {
    const url = URL.createObjectURL(new Blob([json + "\n"], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "jwks.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }

  return (
    <section aria-labelledby="jwk-set-title" className="mt-6 overflow-hidden rounded-md bg-sheet">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line p-3">
        <h2 id="jwk-set-title" className="text-lg font-bold">
          Create a JWK Set
        </h2>
        {jwkSet.length > 0 && (
          <div className="flex flex-wrap gap-2">
            <CopyButton text={json} label="Copy JWK Set" />
            <button className="button" onClick={download}>
              Download jwks.json
            </button>
          </div>
        )}
      </div>
      <div className="grid items-start gap-6 p-3 lg:grid-cols-2">
        <div className="min-w-0">
          <p className="max-w-[70ch] text-sm text-soft">
            {usesKeyPair
              ? "Servers use a JWK Set to publish the public keys that verify their tokens. Generate or paste a key under Signature, then add it here. Private keys are left out."
              : "A JWK Set publishes public keys. Choose an RS, PS, ES or EdDSA algorithm in the header to add one. HMAC secrets must never be published."}
          </p>
          <button className="button mt-3 disabled:opacity-60" onClick={add} disabled={!usesKeyPair || !source}>
            Add key from Signature
          </button>
          <div role="status" className="text-sm">
            {status && <p className={`mt-1 ${status.failed ? "font-medium text-alert" : "text-soft"}`}>{status.text}</p>}
          </div>
          {jwkSet.length > 0 && (
            <ul className="mt-3 border-t border-line">
              {jwkSet.map((entry) => (
                <KeyRow
                  key={entry.id}
                  entry={entry}
                  duplicate={hasDuplicateKid(jwkSet, entry.jwk.kid)}
                  inHeader={entry.jwk.kid !== undefined && entry.jwk.kid === headerKid}
                  onKid={(kid) => setJwkSet((set) => set.map((e) => (e.id === entry.id ? { ...e, jwk: withKid(e.jwk, kid) } : e)))}
                  onRemove={() => {
                    setJwkSet((set) => set.filter((e) => e.id !== entry.id));
                    setStatus(undefined);
                  }}
                  onUseInHeader={
                    tryParseObject(jwt.header) ? () => jwt.setHeader(setField(jwt.header, "kid", entry.jwk.kid)) : undefined
                  }
                />
              ))}
            </ul>
          )}
        </div>
        {jwkSet.length > 0 && (
          <pre
            tabIndex={0}
            role="region"
            aria-label="JWK Set"
            className="min-w-0 font-mono text-sm leading-relaxed whitespace-pre-wrap break-all [font-stretch:75%] [font-variant-ligatures:none]"
          >
            {json}
          </pre>
        )}
      </div>
    </section>
  );
}

function KeyRow(props: {
  entry: JwkSetEntry;
  duplicate: boolean;
  inHeader: boolean;
  onKid: (kid: string) => void;
  onRemove: () => void;
  onUseInHeader?: () => void;
}) {
  const id = useId();
  const { jwk } = props.entry;
  const plain = "min-h-10 text-sm font-medium underline underline-offset-4 disabled:opacity-60";
  return (
    <li className="border-b border-line py-3">
      <label htmlFor={id} className="text-sm font-medium">
        Key ID (kid) <span className="font-normal text-soft">{[jwk.kty, jwk.crv, jwk.alg].filter(Boolean).join(", ")}</span>
      </label>
      <input
        id={id}
        className="field mt-1 font-mono text-sm [font-stretch:75%]"
        value={jwk.kid ?? ""}
        onChange={(e) => props.onKid(e.target.value)}
        aria-describedby={`${id}-note`}
        autoComplete="off"
        autoCapitalize="off"
        spellCheck={false}
      />
      <div id={`${id}-note`} aria-live="polite" className="text-sm">
        {props.duplicate && <p className="mt-1 font-medium text-alert">Another key has the same kid. Servers may pick the wrong one.</p>}
        {jwk.kid === undefined && <p className="mt-1 text-soft">Without a kid, servers have to guess which key fits.</p>}
      </div>
      <div className="flex flex-wrap items-center gap-x-4">
        {props.inHeader ? (
          <span className="flex min-h-10 items-center text-sm text-soft">Same kid as in the header</span>
        ) : (
          <button className={plain} onClick={props.onUseInHeader} disabled={!props.onUseInHeader || jwk.kid === undefined}>
            Use kid in header
          </button>
        )}
        <button className={plain} onClick={props.onRemove}>
          Remove
        </button>
      </div>
    </li>
  );
}
