import { useEffect, useRef, useState } from "react";
import { findAlgorithm } from "./jwt/algorithms.ts";
import { cleanToken } from "./jwt/clean.ts";
import { exampleContent, exampleKeys } from "./jwt/example.ts";
import { parseObject, prettyJson, setField, tryParseObject } from "./jwt/json.ts";
import { generateKeyPair, generateSecret } from "./jwt/keys.ts";
import type { LoadedJwks } from "./jwt/jwks.ts";
import type { JwkSetEntry } from "./jwt/jwkSet.ts";
import { decodeToken, encodeUnsigned, hasSigningKey, headerOf, signToken, verifyToken, type Keys, type Verdict } from "./jwt/token.ts";

interface Doc {
  token: string;
  header: string;
  payload: string;
}

const EMPTY: Doc = { token: "", header: "", payload: "" };
const NO_KEYS: Keys = { secret: { text: "", base64url: false }, privateKey: "", publicKey: "" };

function problemOf(text: string): string | undefined {
  if (!text.trim()) return undefined;
  try {
    parseObject(text);
  } catch (error) {
    return (error as Error).message;
  }
}

/**
 * Token and editors work on the same document from two sides:
 * A change to the token fills the editors, a change to the editors
 * or the signing key rebuilds the token.
 */
export function useJwt() {
  const [doc, setDoc] = useState<Doc>(EMPTY);
  const [keys, setKeys] = useState<Keys>(NO_KEYS);
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  // The JWK Set being created. It holds public keys only.
  const [jwkSet, setJwkSet] = useState<JwkSetEntry[]>([]);
  const [loadedJwks, setLoadedJwks] = useState<LoadedJwks>();
  const [signError, setSignError] = useState<string>();
  // Signing is asynchronous. Only the result of the latest input counts.
  const revision = useRef(0);

  async function rebuild(next: Doc, nextKeys: Keys) {
    const current = ++revision.current;
    setSignError(undefined);
    if (!tryParseObject(next.header) || !tryParseObject(next.payload)) {
      setDoc(next);
      return;
    }
    const alg = findAlgorithm(headerOf(next.header).alg);
    const oldSignature = next.token.split(".")[2] ?? "";
    // Without a matching key the old signature stays, and no longer fits.
    const unsigned = { ...next, token: `${encodeUnsigned(next.header, next.payload)}.${oldSignature}` };
    if (alg && !hasSigningKey(alg, nextKeys)) {
      setDoc(unsigned);
      return;
    }
    setDoc(next);
    try {
      const token = await signToken(next.header, next.payload, nextKeys);
      if (current === revision.current) setDoc({ ...next, token });
    } catch (error) {
      if (current !== revision.current) return;
      setDoc(unsigned);
      setSignError((error as Error).message);
    }
  }

  function update(nextDoc: Doc, nextKeys: Keys) {
    setKeys(nextKeys);
    void rebuild(nextDoc, nextKeys);
  }

  async function loadExample() {
    const current = ++revision.current;
    const next = { token: "", ...exampleContent(Math.floor(Date.now() / 1000)) };
    setSignError(undefined);
    // Creating RSA keys takes a moment. The content is shown meanwhile.
    setDoc(next);
    setKeys(NO_KEYS);
    try {
      const nextKeys = await exampleKeys();
      if (current === revision.current) update(next, nextKeys);
    } catch (error) {
      if (current === revision.current) setSignError((error as Error).message);
    }
  }

  useEffect(() => void loadExample(), []);

  useEffect(() => {
    let stale = false;
    if (!doc.token) setVerdict(null);
    else void verifyToken(doc.token, keys).then((v) => !stale && setVerdict(v));
    return () => {
      stale = true;
    };
  }, [doc.token, keys]);

  const alg = headerOf(doc.header).alg;

  return {
    ...doc,
    keys,
    alg,
    verdict,
    signError,
    /** Where the public key came from, until the key field is changed. */
    jwksUrl: loadedJwks?.text === keys.publicKey ? loadedJwks.url : undefined,
    jwkSet,
    setJwkSet,
    headerProblem: problemOf(doc.header),
    payloadProblem: problemOf(doc.payload),
    loadExample,
    clear() {
      revision.current++;
      setSignError(undefined);
      setDoc(EMPTY);
      setKeys(NO_KEYS);
      setJwkSet([]);
    },
    setToken(input: string) {
      revision.current++;
      setSignError(undefined);
      const token = cleanToken(input);
      if (!token) return setDoc(EMPTY);
      const { header, payload } = decodeToken(token);
      const show = (part: typeof header) => (part.error ? part.text : prettyJson(part.text));
      setDoc({ token, header: show(header), payload: show(payload) });
    },
    setHeader: (header: string) => void rebuild({ ...doc, header }, keys),
    setPayload: (payload: string) => void rebuild({ ...doc, payload }, keys),
    setAlg(name: string) {
      const header = tryParseObject(doc.header) ? doc.header : '{"typ":"JWT"}';
      const payload = doc.payload.trim() ? doc.payload : "{}";
      void rebuild({ ...doc, header: setField(header, "alg", name), payload }, keys);
    },
    /** For keys used to sign: the token is rebuilt. */
    setSigningKeys: (change: Partial<Keys>) => update(doc, { ...keys, ...change }),
    /** A verification key does not change the token. */
    setPublicKey: (publicKey: string) => setKeys((current) => ({ ...current, publicKey })),
    setLoadedJwks(jwks: LoadedJwks) {
      setLoadedJwks(jwks);
      setKeys((current) => ({ ...current, publicKey: jwks.text }));
    },
    async generateKeys() {
      const algorithm = findAlgorithm(alg);
      if (!algorithm) return;
      if (algorithm.family === "hmac") return update(doc, { ...keys, secret: generateSecret(algorithm) });
      const current = ++revision.current;
      try {
        const pair = await generateKeyPair(algorithm);
        if (current === revision.current) update(doc, { ...keys, ...pair });
      } catch (error) {
        if (current === revision.current) setSignError((error as Error).message);
      }
    },
  };
}

export type Jwt = ReturnType<typeof useJwt>;
