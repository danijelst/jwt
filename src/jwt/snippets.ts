import type { Algorithm } from "./algorithms.ts";
import type { JsonObject } from "./json.ts";

export interface SnippetInput {
  alg: Algorithm;
  payload: JsonObject;
  /** Whether the HMAC secret is stored Base64URL-encoded. */
  base64url: boolean;
  /** Address of the JWK Set to look up the public key in. Python and Java need a kid in the token for that. */
  jwksUrl?: string;
}

interface Language {
  name: string;
  install: (input: SnippetInput) => string;
  code: (input: SnippetInput) => string;
  /** Why there is no example for this algorithm. */
  unavailable?: (alg: Algorithm) => string | undefined;
  /** Where the PEM key goes, if not into the environment variable. */
  keyConstant?: string;
  note?: string;
}

/**
 * Examples for verifying the current token. They never contain the secret
 * or key itself, only the place to read it from.
 */
export const LANGUAGES: Language[] = [
  { name: "Node.js", install: () => "npm install jose", code: node },
  {
    name: "React",
    install: () => "npm install jose",
    code: react,
    unavailable: ({ name, family }) =>
      family === "hmac"
        ? `No React example for ${name}: it verifies with the same secret that signs. In the browser, anyone could read that secret and sign their own tokens. Verify on your server, or use an algorithm with a key pair, such as ES256.`
        : undefined,
    keyConstant: "PUBLIC_KEY",
    note: "Use the result only to decide what to show. Your server must still verify the token on every request.",
  },
  { name: "Python", install: () => 'pip install "pyjwt[crypto]"', code: python },
  { name: "Java", install: () => "io.jsonwebtoken: jjwt-api, jjwt-impl, jjwt-jackson (0.13.0)", code: java },
  {
    name: "Go",
    install: (input) => `go get github.com/golang-jwt/jwt/v5${usesJwks(input) ? " github.com/MicahParks/keyfunc/v3" : ""}`,
    code: go,
  },
  {
    name: "Rust",
    install: (input) =>
      [
        "cargo add jsonwebtoken --features aws_lc_rs",
        "cargo add serde_json",
        input.alg.family === "hmac" && input.base64url && "cargo add base64",
        usesJwks(input) && "cargo add reqwest --features json",
      ]
        .filter(Boolean)
        .join(" && "),
    code: rust,
    unavailable: ({ name }) => (name === "ES512" ? "No Rust example for ES512: the jsonwebtoken crate does not support it." : undefined),
  },
];

const usesJwks = ({ alg, jwksUrl }: SnippetInput) => alg.family !== "hmac" && !!jwksUrl;

/** JSON strings are valid string literals in all languages here except Rust. */
const quote = (text: string) => JSON.stringify(text);

/** Rust writes control characters as \u{8} and knows neither \b nor \f. */
const quoteRust = (text: string) =>
  quote(text).replace(/\\(?:u(.{4})|.)/g, (escape, hex?: string) =>
    hex ? `\\u{${hex}}` : escape === "\\b" ? "\\u{8}" : escape === "\\f" ? "\\u{c}" : escape,
  );

/** Joins lines and drops those that don't apply. */
const lines = (...parts: (string | false | undefined)[]) => parts.filter((part) => typeof part === "string").join("\n");

function expectations({ iss, aud }: JsonObject, literal = quote) {
  const audience: unknown = Array.isArray(aud) ? aud[0] : aud;
  return {
    issuer: typeof iss === "string" && literal(iss),
    audience: typeof audience === "string" && literal(audience),
  };
}

function node({ alg, payload, base64url, jwksUrl }: SnippetInput): string {
  const { issuer, audience } = expectations(payload);
  const hmac = alg.family === "hmac";
  const load = hmac ? "" : jwksUrl ? "createRemoteJWKSet, " : "importSPKI, ";
  return lines(
    `import { ${load}jwtVerify } from "jose";`,
    "",
    hmac && !base64url && "const key = new TextEncoder().encode(process.env.JWT_SECRET);",
    hmac && base64url && 'const key = Buffer.from(process.env.JWT_SECRET, "base64url");',
    !hmac && jwksUrl && `const key = createRemoteJWKSet(new URL(${quote(jwksUrl)}));`,
    !hmac && !jwksUrl && `const key = await importSPKI(process.env.JWT_PUBLIC_KEY, "${alg.name}");`,
    "",
    "// Throws if the signature or a claim is not valid.",
    "export async function verify(token) {",
    "  const { payload } = await jwtVerify(token, key, {",
    `    algorithms: ["${alg.name}"],`,
    issuer && `    issuer: ${issuer},`,
    audience && `    audience: ${audience},`,
    '    requiredClaims: ["exp"],',
    "  });",
    "  return payload;",
    "}",
  );
}

function python({ alg, payload, base64url, jwksUrl }: SnippetInput): string {
  const { issuer, audience } = expectations(payload);
  const hmac = alg.family === "hmac";
  const remote = !hmac && jwksUrl;
  return lines(
    hmac && base64url && "import base64",
    !remote && "import os",
    "import jwt",
    "",
    hmac && !base64url && 'key = os.environ["JWT_SECRET"]',
    hmac && base64url && 'secret = os.environ["JWT_SECRET"]',
    hmac && base64url && 'key = base64.urlsafe_b64decode(secret + "=" * (-len(secret) % 4))',
    remote && `jwks = jwt.PyJWKClient(${quote(remote)})`,
    !hmac && !jwksUrl && 'key = os.environ["JWT_PUBLIC_KEY"]',
    "",
    "# Raises jwt.PyJWTError if the signature or a claim is not valid.",
    "def verify(token):",
    remote && "    key = jwks.get_signing_key_from_jwt(token).key",
    "    return jwt.decode(",
    "        token,",
    "        key,",
    `        algorithms=["${alg.name}"],`,
    issuer && `        issuer=${issuer},`,
    audience && `        audience=${audience},`,
    '        options={"require": ["exp"]},',
    "    )",
  );
}

function java({ alg, payload, base64url, jwksUrl }: SnippetInput): string {
  const { issuer, audience } = expectations(payload);
  const hmac = alg.family === "hmac";
  const remote = !hmac && jwksUrl;
  const pem = !hmac && !jwksUrl;
  const factory = { hmac: "", rsa: "RSA", ec: "EC", eddsa: "Ed25519" }[alg.family];
  return lines(
    "import io.jsonwebtoken.*;",
    remote && "import io.jsonwebtoken.security.*;",
    remote && "import java.net.URI;",
    hmac && !base64url && "import java.nio.charset.StandardCharsets;",
    pem && "import java.security.*;",
    pem && "import java.security.spec.X509EncodedKeySpec;",
    ((hmac && base64url) || pem) && "import java.util.Base64;",
    hmac && "import javax.crypto.SecretKey;",
    hmac && "import javax.crypto.spec.SecretKeySpec;",
    "",
    "public class TokenVerifier {",
    "    private final JwtParser parser;",
    "",
    "    public TokenVerifier() throws Exception {",
    hmac && !base64url && '        byte[] secret = System.getenv("JWT_SECRET").getBytes(StandardCharsets.UTF_8);',
    hmac && base64url && '        byte[] secret = Base64.getUrlDecoder().decode(System.getenv("JWT_SECRET"));',
    hmac && `        SecretKey key = new SecretKeySpec(secret, "HmacSHA${alg.name.slice(2)}");`,
    remote && "        // Loaded once: after a key rotation, create a new TokenVerifier.",
    remote && "        JwkSet keys;",
    remote && `        try (var in = URI.create(${quote(remote)}).toURL().openStream()) {`,
    remote && "            keys = Jwks.setParser().build().parse(in);",
    remote && "        }",
    pem && '        String pem = System.getenv("JWT_PUBLIC_KEY").replaceAll("-----[A-Z ]+-----|\\\\s", "");',
    pem && "        var spec = new X509EncodedKeySpec(Base64.getDecoder().decode(pem));",
    pem && `        PublicKey key = KeyFactory.getInstance("${factory}").generatePublic(spec);`,
    "        parser = Jwts.parser()",
    `            .sig().clear().add(Jwts.SIG.${alg.name}).and()`,
    !remote && "            .verifyWith(key)",
    remote && "            .keyLocator(header -> keys.getKeys().stream()",
    remote && "                .filter(jwk -> jwk.getId() != null && jwk.getId().equals(header.get(\"kid\")))",
    remote && "                .findFirst().orElseThrow(() -> new JwtException(\"unknown kid\")).toKey())",
    issuer && `            .requireIssuer(${issuer})`,
    audience && `            .requireAudience(${audience})`,
    "            .build();",
    "    }",
    "",
    "    // Throws JwtException if the signature or a claim is not valid.",
    "    public Claims verify(String token) {",
    "        Claims claims = parser.parseSignedClaims(token).getPayload();",
    '        if (claims.getExpiration() == null) throw new JwtException("exp is missing");',
    "        return claims;",
    "    }",
    "}",
  );
}

function react({ alg, payload, jwksUrl }: SnippetInput): string {
  const { issuer, audience } = expectations(payload);
  return lines(
    `import { ${jwksUrl ? "createRemoteJWKSet" : "importSPKI"}, jwtVerify } from "jose";`,
    'import { useEffect, useState } from "react";',
    "",
    jwksUrl && `const key = createRemoteJWKSet(new URL(${quote(jwksUrl)}));`,
    !jwksUrl && "const PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----",
    !jwksUrl && "...",
    !jwksUrl && "-----END PUBLIC KEY-----`;",
    "",
    "// Throws if the signature or a claim is not valid.",
    "async function verify(token) {",
    !jwksUrl && `  const key = await importSPKI(PUBLIC_KEY, "${alg.name}");`,
    "  const { payload } = await jwtVerify(token, key, {",
    `    algorithms: ["${alg.name}"],`,
    issuer && `    issuer: ${issuer},`,
    audience && `    audience: ${audience},`,
    '    requiredClaims: ["exp"],',
    "  });",
    "  return payload;",
    "}",
    "",
    "// Returns { claims } or { error }, and {} while it is still checking.",
    "export function useVerifiedToken(token) {",
    "  const [result, setResult] = useState({});",
    "  useEffect(() => {",
    "    let current = true;",
    "    verify(token).then(",
    "      (claims) => current && setResult({ token, claims }),",
    "      (error) => current && setResult({ token, error }),",
    "    );",
    "    return () => {",
    "      current = false;",
    "    };",
    "  }, [token]);",
    "  return result.token === token ? result : {};",
    "}",
  );
}

function go(input: SnippetInput): string {
  const { alg, payload, base64url, jwksUrl } = input;
  const { issuer, audience } = expectations(payload);
  const hmac = alg.family === "hmac";
  const remote = usesJwks(input);
  const parse = { hmac: "", rsa: "ParseRSAPublicKeyFromPEM", ec: "ParseECPublicKeyFromPEM", eddsa: "ParseEdPublicKeyFromPEM" }[alg.family];
  return lines(
    "package auth",
    "",
    "import (",
    remote && '\t"context"',
    hmac && base64url && '\t"encoding/base64"',
    hmac && '\t"errors"',
    !remote && '\t"os"',
    "",
    remote && '\t"github.com/MicahParks/keyfunc/v3"',
    '\t"github.com/golang-jwt/jwt/v5"',
    ")",
    "",
    remote && "// LoadKeys fetches the keys and keeps them up to date until ctx ends. Call it once at startup.",
    remote && "func LoadKeys(ctx context.Context) (keyfunc.Keyfunc, error) {",
    remote && `\treturn keyfunc.NewDefaultCtx(ctx, []string{${quote(jwksUrl!)}})`,
    !remote && "// LoadKey reads the key from the environment. Call it once at startup.",
    !remote && "func LoadKey() (any, error) {",
    hmac && '\tsecret := os.Getenv("JWT_SECRET")',
    hmac && '\tif secret == "" {',
    hmac && '\t\treturn nil, errors.New("JWT_SECRET is not set")',
    hmac && "\t}",
    hmac && !base64url && "\treturn []byte(secret), nil",
    hmac && base64url && "\treturn base64.RawURLEncoding.DecodeString(secret)",
    !hmac && !remote && `\treturn jwt.${parse}([]byte(os.Getenv("JWT_PUBLIC_KEY")))`,
    "}",
    "",
    "// Verify returns an error if the signature or a claim is not valid.",
    remote ? "func Verify(token string, keys keyfunc.Keyfunc) (jwt.MapClaims, error) {" : "func Verify(token string, key any) (jwt.MapClaims, error) {",
    "\tclaims := jwt.MapClaims{}",
    "\t_, err := jwt.ParseWithClaims(token, claims,",
    remote ? "\t\tkeys.Keyfunc," : "\t\tfunc(*jwt.Token) (any, error) { return key, nil },",
    `\t\tjwt.WithValidMethods([]string{"${alg.name}"}),`,
    issuer && `\t\tjwt.WithIssuer(${issuer}),`,
    audience && `\t\tjwt.WithAudience(${audience}),`,
    "\t\tjwt.WithExpirationRequired(),",
    "\t)",
    "\tif err != nil {",
    "\t\treturn nil, err",
    "\t}",
    "\treturn claims, nil",
    "}",
  );
}

function rust(input: SnippetInput): string {
  const { alg, payload, base64url, jwksUrl } = input;
  const { issuer, audience } = expectations(payload, quoteRust);
  const hmac = alg.family === "hmac";
  const remote = usesJwks(input);
  const parse = { hmac: "", rsa: "from_rsa_pem", ec: "from_ec_pem", eddsa: "from_ed_pem" }[alg.family];
  const required = ['"exp"', issuer && '"iss"', audience && '"aud"'].filter(Boolean).join(", ");
  return lines(
    hmac && base64url && "use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};",
    remote && "use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};",
    !remote && "use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};",
    "use serde_json::Value;",
    !remote && "use std::env;",
    "use std::error::Error;",
    "",
    remote && "/// Fetches the keys. Call it at startup, and again after a key rotation.",
    remote && "pub async fn load_keys() -> Result<JwkSet, Box<dyn Error>> {",
    remote && `    let response = reqwest::get(${quoteRust(jwksUrl!)}).await?;`,
    remote && "    Ok(response.error_for_status()?.json().await?)",
    !remote && "/// Reads the key from the environment. Call it once at startup.",
    !remote && "pub fn load_key() -> Result<DecodingKey, Box<dyn Error>> {",
    hmac && '    let secret = env::var("JWT_SECRET")?;',
    hmac && !base64url && "    Ok(DecodingKey::from_secret(secret.as_bytes())?)",
    hmac && base64url && "    Ok(DecodingKey::from_secret(&URL_SAFE_NO_PAD.decode(secret)?)?)",
    !hmac && !remote && '    let pem = env::var("JWT_PUBLIC_KEY")?;',
    !hmac && !remote && `    Ok(DecodingKey::${parse}(pem.as_bytes())?)`,
    "}",
    "",
    "/// Fails if the signature or a claim is not valid.",
    remote && "pub fn verify(token: &str, keys: &JwkSet) -> Result<Value, Box<dyn Error>> {",
    remote && '    let kid = decode_header(token)?.kid.ok_or("kid is missing")?;',
    remote && '    let key = DecodingKey::from_jwk(keys.find(&kid).ok_or("unknown kid")?)?;',
    !remote && "pub fn verify(token: &str, key: &DecodingKey) -> Result<Value, Box<dyn Error>> {",
    `    let mut validation = Validation::new(Algorithm::${alg.name});`,
    "    validation.validate_nbf = true;",
    `    validation.set_required_spec_claims(&[${required}]);`,
    issuer && `    validation.set_issuer(&[${issuer}]);`,
    audience && `    validation.set_audience(&[${audience}]);`,
    `    Ok(decode::<Value>(token, ${remote ? "&key" : "key"}, &validation)?.claims)`,
    "}",
  );
}
