import { isTimeClaim } from "./claims.ts";
import { minifyJson } from "./json.ts";

/** Kind of form field used to edit a claim. */
export type FieldKind = "time" | "text" | "number" | "boolean" | "list" | "json";

export function fieldKind(name: string, json: string): FieldKind {
  if (isTimeClaim(name)) return "time";
  const value: unknown = JSON.parse(json);
  if (typeof value === "string") return "text";
  if (typeof value === "number") return "number";
  if (typeof value === "boolean") return "boolean";
  // With one entry per line, empty entries and line breaks would get lost.
  if (Array.isArray(value) && value.every((v) => typeof v === "string" && v.trim() === v && v !== "" && !/[\r\n]/.test(v))) return "list";
  return "json";
}

/** Text the field shows for a value. */
export function toFieldText(kind: FieldKind, json: string): string {
  const value: unknown = JSON.parse(json);
  if (kind === "time") return typeof value === "number" ? toLocalInput(value) : "";
  if (kind === "text") return value as string;
  if (kind === "list") return (value as string[]).join("\n");
  return json;
}

/** Input as JSON text, or null while it is not a valid value. */
export function fromFieldText(kind: FieldKind, text: string): string | null {
  switch (kind) {
    case "time": {
      const time = text ? new Date(text).getTime() : NaN;
      return Number.isNaN(time) ? null : String(Math.floor(time / 1000));
    }
    case "text":
      return JSON.stringify(text);
    case "list":
      return JSON.stringify(text.split("\n").map((line) => line.trim()).filter(Boolean));
    default:
      try {
        const value: unknown = JSON.parse(text);
        return kind === "number" && typeof value !== "number" ? null : minifyJson(text);
      } catch {
        return null;
      }
  }
}

/** Starting value for a new claim. */
export function initialJson(name: string, kind: FieldKind, now: number): string {
  if (isTimeClaim(name)) return String(Math.floor(now) + (name === "exp" ? 3600 : 0));
  return { time: "0", text: '""', number: "0", boolean: "true", list: "[]", json: "{}" }[kind];
}

/** Local time in the format of datetime-local. Empty if the field cannot show it. */
function toLocalInput(seconds: number): string {
  const d = new Date(seconds * 1000);
  const year = d.getFullYear();
  if (!(year >= 1 && year <= 9999)) return "";
  const two = (n: number) => String(n).padStart(2, "0");
  // Browsers drop zero seconds. A different spelling would make React reset the field while typing.
  const secondsPart = d.getSeconds() ? `:${two(d.getSeconds())}` : "";
  return `${String(year).padStart(4, "0")}-${two(d.getMonth() + 1)}-${two(d.getDate())}T${two(d.getHours())}:${two(d.getMinutes())}${secondsPart}`;
}
