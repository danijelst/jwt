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

/**
 * Examples for verifying the current token on a server. They never contain
 * the secret or key itself, only the environment variable to read it from.
 */
export const LANGUAGES = [
  { name: "Node.js", install: "npm install jose", code: node },
  { name: "Python", install: 'pip install "pyjwt[crypto]"', code: python },
  { name: "Java", install: "io.jsonwebtoken: jjwt-api, jjwt-impl, jjwt-jackson (0.13.0)", code: java },
] as const;

/** JSON strings are valid string literals in all three languages. */
const quote = (text: string) => JSON.stringify(text);

/** Joins lines and drops those that don't apply. */
const lines = (...parts: (string | false | undefined)[]) => parts.filter((part) => typeof part === "string").join("\n");

function expectations({ iss, aud }: JsonObject) {
  const audience: unknown = Array.isArray(aud) ? aud[0] : aud;
  return {
    issuer: typeof iss === "string" && quote(iss),
    audience: typeof audience === "string" && quote(audience),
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
