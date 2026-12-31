import { useEffect, useState } from "react";
import { Panel, ResultBar } from "./App.tsx";
import { checkValidity } from "./jwt/claims.ts";
import { decryptToken, encryptedExample, isEncrypted, keyNeededFor, type Decryption, type KeyNeeded } from "./jwt/jwe.ts";
import { prettyJson, tryParseObject } from "./jwt/json.ts";
import type { HmacSecret } from "./jwt/keys.ts";
import { decodeToken, headerOf } from "./jwt/token.ts";
import { JsonText } from "./OverlayEditor.tsx";

const COLOR = { decrypted: "bg-valid", failed: "bg-broken", "missing-key": "bg-open", error: "bg-open" };
const NO_KEY: HmacSecret = { text: "", base64url: true };

/** Holds the decryption key and the decrypted content, only in memory. */
export function useJwe(token: string) {
  const encrypted = isEncrypted(token);
  const [key, setKey] = useState(NO_KEY);
  const [result, setResult] = useState<Decryption | null>(null);

  useEffect(() => {
    let stale = false;
    if (!encrypted) setResult(null);
    else void decryptToken(token, key).then((r) => !stale && setResult(r));
    return () => {
      stale = true;
    };
  }, [encrypted, token, key]);

  return {
    encrypted,
    key,
    setKey,
    result,
    color: result ? COLOR[result.state] : "bg-open",
    clear: () => setKey(NO_KEY),
    async loadExample() {
      const { token, privateKey } = await encryptedExample();
      setKey({ ...NO_KEY, text: privateKey });
      return token;
    },
  };
}

type Jwe = ReturnType<typeof useJwe>;

/** The claims as JSON text, also those of a signed token inside. */
function claimsOf(result: Decryption | null): string | undefined {
  if (result?.state !== "decrypted") return undefined;
  if (result.kind === "claims") return result.text;
  if (result.kind === "token" && !isEncrypted(result.text)) return decodeToken(result.text).payload.text;
}

export function EncryptedResult({ jwe, now }: { jwe: Jwe; now: number }) {
  const { result, color } = jwe;
  const claims = tryParseObject(claimsOf(result) ?? "");
  const text = !result ? "Decrypting…" : result.state === "decrypted" ? "Encrypted token, decrypted" : result.message;
  return <ResultBar text={text} color={color} validity={claims && checkValidity(claims, now)} />;
}

export function EncryptedPanels({ jwe, header, openToken }: { jwe: Jwe; header: string; openToken: (token: string) => void }) {
  const needed = tryKeyNeeded(header);
  return (
    <div className="mt-6 grid items-start gap-6 lg:grid-cols-[minmax(0,4fr)_minmax(0,5fr)_minmax(0,4fr)]">
      <Panel title="Header" color="bg-head" copy={header}>
        <ReadOnly label="Header as JSON" text={header} json />
      </Panel>
      <Content result={jwe.result} fromAnyone={needed?.kind === "private"} openToken={openToken} />
      <Panel title="Decryption key" color={jwe.color}>
        {needed ? (
          <KeyField needed={needed} value={jwe.key} onChange={jwe.setKey} />
        ) : (
          <p className="p-3 text-soft">This token can't be decrypted here, so no key is needed.</p>
        )}
      </Panel>
    </div>
  );
}

function tryKeyNeeded(header: string): KeyNeeded | undefined {
  try {
    return keyNeededFor(headerOf(header));
  } catch {
    return undefined;
  }
}

interface ContentProps {
  result: Decryption | null;
  /** The key for encrypting is public, so the content could come from anyone. */
  fromAnyone: boolean;
  openToken: (token: string) => void;
}

function Content({ result, fromAnyone, openToken }: ContentProps) {
  if (result?.state !== "decrypted") {
    return (
      <Panel title="Content" color="bg-body">
        <p className="p-3 text-soft">The content is encrypted. It appears here once the key fits.</p>
      </Panel>
    );
  }
  const claims = claimsOf(result);
  const text = claims === undefined ? result.text : prettyJson(claims);
  return (
    <Panel title="Content" color="bg-body" copy={text}>
      {result.kind === "binary" ? (
        <p className="p-3 text-soft">The token was decrypted, but its content is not text.</p>
      ) : (
        <ReadOnly label="Decrypted content" text={text} json={claims !== undefined} />
      )}
      <div className="border-t border-line p-3 text-sm">
        {result.kind === "token" ? (
          <>
            <p>
              {claims === undefined
                ? "Inside is another encrypted token. Open it to decrypt it."
                : "Inside is a signed token. Open it to verify its signature."}
            </p>
            <button className="button mt-2" onClick={() => openToken(result.text)}>
              Open inner token
            </button>
          </>
        ) : (
          <p className="text-soft">
            {fromAnyone
              ? "This doesn't show who created the token. Anyone with the public key can encrypt."
              : "Everyone who has the key can read and create such tokens."}
          </p>
        )}
      </div>
    </Panel>
  );
}

function ReadOnly({ label, text, json }: { label: string; text: string; json: boolean }) {
  return (
    <pre
      tabIndex={0}
      role="region"
      aria-label={label}
      className="min-h-32 p-3 font-mono leading-relaxed whitespace-pre-wrap wrap-anywhere [font-stretch:75%] [font-variant-ligatures:none]"
    >
      {json ? <JsonText text={text} /> : text}
    </pre>
  );
}

const FIELD = {
  private: { label: "Private key for decrypting", placeholder: "PEM or JWK" },
  shared: { label: "Shared key for decrypting", placeholder: "Key or JWK" },
  password: { label: "Password for decrypting", placeholder: "" },
};

function KeyField({ needed, value, onChange }: { needed: KeyNeeded; value: HmacSecret; onChange: (key: HmacSecret) => void }) {
  const { label, placeholder } = FIELD[needed.kind];
  return (
    <div className="flex flex-col gap-4 p-3">
      <div>
        <label htmlFor="decryption-key" className="text-sm font-medium">
          {label}
        </label>
        <textarea
          id="decryption-key"
          className={`field mt-1 font-mono text-sm [font-stretch:75%] ${needed.kind === "private" ? "min-h-40" : "min-h-24"}`}
          placeholder={placeholder}
          value={value.text}
          onChange={(e) => onChange({ ...value, text: e.target.value })}
          spellCheck={false}
          autoComplete="off"
          autoCapitalize="off"
        />
        {needed.kind === "shared" && <p className="mt-1 text-sm text-soft">Exactly {needed.bytes} bytes</p>}
      </div>
      {needed.kind === "shared" && (
        <label className="flex min-h-10 items-center gap-2 text-sm">
          <input
            type="checkbox"
            className="size-5 accent-head"
            checked={value.base64url}
            onChange={(e) => onChange({ ...value, base64url: e.target.checked })}
          />
          Key is Base64-encoded
        </label>
      )}
      <p className="text-sm text-soft">The key and the decrypted content stay in this tab. Nothing is sent or stored.</p>
    </div>
  );
}
