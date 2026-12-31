import type { JsonObject } from "./json.ts";

const MEANINGS: Record<string, string> = {
  iss: "Issuer",
  sub: "Subject, usually the user ID",
  aud: "Audience the token is meant for",
  exp: "Expires",
  nbf: "Not valid before",
  iat: "Issued",
  jti: "Unique token ID",
  auth_time: "Time of sign-in",
  azp: "Application that requested the token",
  scope: "Permissions",
  email: "Email address",
};
export const KNOWN_CLAIMS = Object.keys(MEANINGS);
const TIME_CLAIMS = new Set(["exp", "nbf", "iat", "auth_time"]);

/** Seconds since 1970 stay below this for the next 3000 years. Anything above is milliseconds. */
const MAX_SECONDS = 1e11;

/** Whether the value can be shown as a date, meaning seconds since 1970. */
export function isTimestamp(value: unknown): value is number {
  return typeof value === "number" && Math.abs(value) <= MAX_SECONDS;
}

export function isTimeClaim(name: string): boolean {
  return TIME_CLAIMS.has(name);
}

export function meaningOf(name: string): string | undefined {
  return Object.hasOwn(MEANINGS, name) ? MEANINGS[name] : undefined;
}

/** Why the value of a time claim is not a usable time. */
export function timeProblem(value: unknown): string | undefined {
  if (typeof value !== "number") return "Must be a number of seconds since 1970.";
  if (value > MAX_SECONDS) return "Looks like milliseconds. JWT counts in seconds.";
  if (!isTimestamp(value)) return "This is not a usable date.";
}

export type Validity = { state: "active" | "expired" | "not-yet" | "no-expiry" | "unreadable"; message: string };

export function checkValidity(payload: JsonObject, now: number): Validity {
  const { exp, nbf } = payload;
  for (const [name, value] of Object.entries({ exp, nbf })) {
    if (value !== undefined && typeof value !== "number") {
      return { state: "unreadable", message: `“${name}” is not a number, so the lifetime can't be checked` };
    }
  }
  if (typeof exp === "number" && now >= exp) return { state: "expired", message: `Expired ${relative(exp - now)}` };
  if (typeof nbf === "number" && now < nbf) return { state: "not-yet", message: `Not valid yet, starts ${relative(nbf - now)}` };
  if (typeof exp === "number") return { state: "active", message: `Expires ${relative(exp - now)}` };
  return { state: "no-expiry", message: "Never expires, “exp” is missing" };
}

const UNITS: [Intl.RelativeTimeFormatUnit, number][] = [
  ["year", 31_557_600],
  ["month", 2_629_800],
  ["day", 86_400],
  ["hour", 3_600],
  ["minute", 60],
  ["second", 1],
];
const relativeFormat = new Intl.RelativeTimeFormat("en", { numeric: "always" });

export function relative(seconds: number): string {
  const [unit, size] = UNITS.find(([, s]) => Math.abs(seconds) >= s) ?? ["second", 1];
  return relativeFormat.format(Math.trunc(seconds / size), unit);
}

/** Length of a time span, such as “30 days”. */
export function duration(seconds: number): string {
  const [unit, size] = UNITS.find(([, s]) => seconds >= s) ?? ["second", 1];
  return new Intl.NumberFormat("en", { style: "unit", unit, unitDisplay: "long" }).format(Math.trunc(seconds / size));
}
