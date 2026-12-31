# JWT Debugger

Read, edit, sign and verify JSON Web Tokens right in your browser: https://danijelst.github.io/jwt/

- **Decode:** Paste a token, and its header and payload appear as JSON. It is also found inside an Authorization header, a curl command, a JSON response or a URL, with quotes and line breaks removed.
- **Create:** Change the header, payload or key, and the token is signed again right away.
- **Claims form:** Edit, add and remove claims with fitting fields and a date picker. The form and the JSON are two views of the same payload.
- **Verify:** The result stands right below the token, in green or red. The lifetime (`exp`, `nbf`) is shown separately.
- **Workbench:** On wide screens the token stays in view next to its parts. On phones the parts are behind tabs. Each part has a sentence on what it is for.
- **Encrypted tokens (JWE):** Recognized and decrypted with your own key: RSA-OAEP, ECDH-ES, AES key wrap, a shared key (`dir`) or a password (PBES2). A signed token inside can be opened with one click.
- **Code examples:** Code that verifies the current token, for Node.js and React (jose), Python (PyJWT), Java (JJWT), Go (golang-jwt) and Rust (jsonwebtoken).
- **Security notes:** Warns about `alg: none`, short secrets, a missing or distant expiry, keys supplied in the header, and confidential claims.
- **Algorithms:** HS, RS, PS and ES with 256, 384 and 512 each, plus EdDSA (Ed25519).
- **Keys:** PEM (PKCS#8, SPKI, PKCS#1), JWK and JWK Set. A JWK Set can also be loaded from its URL or the issuer's domain, if the provider allows access from browsers (CORS). The `kid` in the header picks the key. Key pairs and secrets can be generated.
- **Create a JWK Set:** Collect the public keys from the signature panel, edit their `kid`, and copy or download the result as `jwks.json`. Private keys and secrets are left out.
- **Dark mode:** Follows the browser by default. A light or dark theme can be chosen instead and is remembered.
- **Offline:** After the first visit the page works without a network and can be installed as an app.

## Development

Requires [Bun](https://bun.com).

```bash
bun install
bun run dev     # local server
bun run test    # tests, including against the jose library
bun run build   # type check and build to dist/
```

Every push to `main` is tested, built and published to GitHub Pages. Pull requests are only tested and built.

## Structure

| Path | Content |
| --- | --- |
| `src/jwt/` | JWT logic without UI, cryptography through WebCrypto, for encrypted tokens through jose |
| `src/useJwt.ts` | Keeps token, editors and keys in sync |
| `src/App.tsx` | User interface |
| `src/ui.tsx` | Shared pieces: tabs, token parts, result, copy button |
| `src/Encrypted.tsx` | User interface for encrypted tokens |
| `src/theme.tsx` | Theme choice, light or dark |
| `src/sw.js`, `pwa.ts` | Service worker, and the Vite plugin that gives it the list of files |
| `src/visits.ts` | Counts page views |
| `src/install.tsx` | Service worker registration and install button |

## Privacy

There is no backend, only the browser processes tokens and keys. The app stores its own files and the chosen theme, never tokens or keys. Loading a JWK Set asks the given server directly, without sending the token. No third-party script runs on the page. For visitor statistics, `src/visits.ts` sends one page view to Rybbit, without URL parameters and without anything entered. The page does not run inside frames of other websites.
