import type { JsonObject } from "./json.ts";

const MEANINGS: Record<string, string> = {
  iss: "Aussteller",
  sub: "Subjekt, meist die Benutzer-ID",
  aud: "Empfänger, für den das Token gilt",
  exp: "Läuft ab",
  nbf: "Gültig ab",
  iat: "Ausgestellt",
  jti: "Eindeutige Token-ID",
  auth_time: "Zeitpunkt der Anmeldung",
  azp: "Anwendung, die das Token angefordert hat",
  scope: "Berechtigungen",
  email: "E-Mail-Adresse",
};
const TIME_CLAIMS = new Set(["exp", "nbf", "iat", "auth_time"]);

export interface Claim {
  name: string;
  meaning?: string;
  value: string;
  problem?: string;
}

export function describeClaims(payload: JsonObject, now: number): Claim[] {
  return Object.entries(payload).map(([name, raw]) => {
    const claim: Claim = {
      name,
      meaning: Object.hasOwn(MEANINGS, name) ? MEANINGS[name] : undefined,
      value: typeof raw === "string" ? raw : JSON.stringify(raw),
    };
    if (!TIME_CLAIMS.has(name)) return claim;
    if (typeof raw !== "number") return { ...claim, problem: "Muss eine Zahl in Sekunden seit 1970 sein." };
    if (raw > 1e11) return { ...claim, problem: "Sieht nach Millisekunden aus. JWT rechnet in Sekunden." };
    return { ...claim, value: `${formatTime(raw)} (${relative(raw - now)})` };
  });
}

export type Validity = { state: "active" | "expired" | "not-yet" | "no-expiry" | "unreadable"; message: string };

export function checkValidity(payload: JsonObject, now: number): Validity {
  const { exp, nbf } = payload;
  for (const [name, value] of Object.entries({ exp, nbf })) {
    if (value !== undefined && typeof value !== "number") {
      return { state: "unreadable", message: `„${name}“ ist keine Zahl, die Laufzeit lässt sich nicht prüfen` };
    }
  }
  if (typeof exp === "number" && now >= exp) return { state: "expired", message: `Abgelaufen ${relative(exp - now)}` };
  if (typeof nbf === "number" && now < nbf) return { state: "not-yet", message: `Erst gültig ${relative(nbf - now)}` };
  if (typeof exp === "number") return { state: "active", message: `Läuft ab ${relative(exp - now)}` };
  return { state: "no-expiry", message: "Ohne Ablaufzeit, „exp“ fehlt" };
}

function formatTime(seconds: number): string {
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? String(seconds) : date.toLocaleString("de-DE", { dateStyle: "medium", timeStyle: "medium" });
}

const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 31_557_600],
  ["month", 2_629_800],
  ["day", 86_400],
  ["hour", 3_600],
  ["minute", 60],
  ["second", 1],
];
const relativeFormat = new Intl.RelativeTimeFormat("de", { numeric: "always" });

export function relative(seconds: number): string {
  const [unit, size] = UNITS.find(([, s]) => Math.abs(seconds) >= s) ?? ["second", 1];
  return relativeFormat.format(Math.trunc(seconds / size), unit);
}
