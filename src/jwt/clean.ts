import { base64UrlToText } from "./base64url.ts";
import { tryParseObject } from "./json.ts";

/**
 * Token characters, continued on the next line if that line holds nothing else
 * and does not start another token.
 */
const RUN = /[\w.-]+(?:[ \t]*\r?\n[ \t]*(?!e[yw][\w-]+\.[\w-]*\.)[\w.-]+(?=[ \t]*(?:[\r\n"'`,;)\]}]|$)))*/g;
/** What may follow a token. Anything else, such as “=” or “/”, is a mistake worth showing. */
const END = /^(?:$|[\s"'`,;&#<>()[\]{}|\\])/;
const PREFIX = /^[\s"'`]*(?:authorization["']?\s*:[\s"'`]*)?(?:bearer(?:\s+|$))?/i;
const SUFFIX = /[\s"'`,;]+$/;

/**
 * Finds the token in pasted text such as an Authorization header, a curl
 * command or a JSON response. Text without a complete token only loses a
 * prefix, quotes and whitespace, so that mistakes in it stay visible.
 */
export function cleanToken(input: string): string {
  const trimmed = input.trim();
  if (/^[\w.-]*$/.test(trimmed)) return trimmed;

  const rest = trimmed.replace(PREFIX, "").replace(SUFFIX, "").replace(/\s+/g, "");
  if (isToken(rest)) return rest;

  // Escapes would otherwise stick to the token: Bearer%20eyJ…, \neyJ…
  const text = trimmed.replace(/%[0-9a-f]{2}/gi, " ").replace(/(?:\\+r)?\\+n|\\\r?\n/g, "\n");
  for (const run of text.matchAll(RUN)) {
    if (!END.test(text.slice(run.index + run[0].length, run.index + run[0].length + 1))) continue;
    const found = run[0].replace(/\s+/g, "");
    if (isToken(found)) return found;
    // The full stop of a sentence
    if (found.endsWith(".") && isToken(found.slice(0, -1))) return found.slice(0, -1);
  }
  return rest;
}

/** Three parts, or five if encrypted, and a readable header. */
function isToken(text: string): boolean {
  if (!/^[\w.-]+$/.test(text)) return false;
  const parts = text.split(".");
  if (parts.length !== 3 && parts.length !== 5) return false;
  try {
    const header = tryParseObject(base64UrlToText(parts[0]!));
    return !!header && parts.length === ("enc" in header ? 5 : 3);
  } catch {
    return false;
  }
}
