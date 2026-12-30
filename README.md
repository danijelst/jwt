# JWT-Debugger

JSON Web Tokens lesen, ändern, signieren und prüfen, direkt im Browser: https://danijelst.github.io/jwt/

- **Dekodieren:** Token einfügen, Header und Payload erscheinen als JSON. „Bearer“ und Umbrüche werden entfernt.
- **Erstellen:** Header, Payload oder Schlüssel ändern, das Token wird sofort neu signiert.
- **Prüfen:** Die Signatur trägt die Farbe ihres Ergebnisses. Die Laufzeit (`exp`, `nbf`) wird getrennt angezeigt.
- **Algorithmen:** HS, RS, PS und ES jeweils mit 256, 384 und 512, dazu EdDSA (Ed25519).
- **Schlüssel:** PEM (PKCS#8, SPKI, PKCS#1), JWK und JWK Set. Schlüsselpaare und Secrets lassen sich erzeugen.

## Entwicklung

Benötigt [Bun](https://bun.com).

```bash
bun install
bun run dev     # lokaler Server
bun run test    # Tests, unter anderem gegen die Bibliothek jose
bun run build   # Typprüfung und Build nach dist/
```

Jeder Push auf `main` wird getestet, gebaut und auf GitHub Pages veröffentlicht. Pull Requests werden nur getestet und gebaut.

## Aufbau

| Pfad | Inhalt |
| --- | --- |
| `src/jwt/` | JWT-Logik ohne Oberfläche, Kryptografie über WebCrypto |
| `src/useJwt.ts` | Hält Token, Editoren und Schlüssel synchron |
| `src/App.tsx` | Oberfläche |

## Datenschutz

Es gibt kein Backend, Token und Schlüssel verarbeitet nur der Browser. Die Seite bindet Rybbit für Besucherstatistiken ein. Die App ist mit der Klasse `rr-block` von Sitzungsaufzeichnungen ausgenommen, und `src/main.tsx` hält Kopier-Ereignisse vom Skript fern.
