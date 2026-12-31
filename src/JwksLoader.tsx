import { useEffect, useRef, useState } from "react";
import type { Algorithm } from "./jwt/algorithms.ts";
import { describeKeyChoice, loadJwks } from "./jwt/jwks.ts";
import { headerOf } from "./jwt/token.ts";
import type { Jwt } from "./useJwt.ts";

/** Fills the public key field with the JWK Set from an address. Loads only on request, never on its own. */
export function JwksLoader({ jwt, alg }: { jwt: Jwt; alg: Algorithm }) {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string>();
  const [loaded, setLoaded] = useState<string>();
  const request = useRef<AbortController>(undefined);
  useEffect(() => () => request.current?.abort(), []);

  async function load() {
    request.current?.abort();
    const current = (request.current = new AbortController());
    setLoading(true);
    setError(undefined);
    setLoaded(undefined);
    try {
      const jwks = await loadJwks(url, current.signal);
      if (current.signal.aborted) return;
      jwt.setLoadedJwks(jwks);
      setLoaded(jwks.text);
    } catch (e) {
      if (current.signal.aborted) return;
      setError((e as Error).message);
    }
    setLoading(false);
  }

  // Once the key field is edited by hand, the message no longer applies.
  const choice = loaded !== undefined && loaded === jwt.keys.publicKey ? describeKeyChoice(loaded, alg, headerOf(jwt.header).kid) : undefined;

  return (
    <div>
      <label htmlFor="jwks-url" className="text-sm font-medium">
        Load public key from a JWKS URL
      </label>
      <div className="mt-1 flex flex-wrap gap-2">
        <input
          id="jwks-url"
          type="url"
          className="field min-w-0 flex-[1_1_12rem]"
          placeholder="JWKS URL or issuer domain"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && url.trim() && void load()}
          aria-describedby="jwks-status"
          aria-invalid={!!error}
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
        />
        <button className="button disabled:opacity-60" onClick={load} disabled={loading || !url.trim()}>
          {loading ? "Loading…" : "Load keys"}
        </button>
      </div>
      <div id="jwks-status" aria-live="polite" className="text-sm wrap-anywhere">
        {error && <p className="mt-1 font-medium text-alert">{error}</p>}
        {choice && <p className={`mt-1 ${choice.ok ? "text-soft" : "font-medium text-alert"}`}>{choice.text}</p>}
      </div>
    </div>
  );
}
