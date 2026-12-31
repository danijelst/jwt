/**
 * JSON is reformatted as text here instead of through JSON.parse/stringify.
 * Otherwise large numbers (such as 64-bit IDs) would be rounded, and the
 * debugger would show or sign something other than what the token contains.
 */
const TOKEN = /"(?:\\.|[^"\\])*"|[{}[\]:,]|[^\s{}[\]:,"]+/g;

export type JsonObject = Record<string, unknown>;

/** Indenting makes deeply nested JSON huge, so a small token could freeze the page. */
const MAX_DEPTH = 100;

function isTooDeep(text: string): boolean {
  let depth = 0;
  for (const [token] of text.matchAll(TOKEN)) {
    if ((token === "{" || token === "[") && ++depth > MAX_DEPTH) return true;
    if (token === "}" || token === "]") depth--;
  }
  return false;
}

export function parseObject(text: string): JsonObject {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error("This is not valid JSON.");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Expected a JSON object in curly braces.");
  }
  if (isTooDeep(text)) throw new Error(`The JSON is nested more than ${MAX_DEPTH} levels deep.`);
  return value as JsonObject;
}

export function tryParseObject(text: string): JsonObject | null {
  try {
    return parseObject(text);
  } catch {
    return null;
  }
}

export function minifyJson(text: string): string {
  return (text.match(TOKEN) ?? []).join("");
}

export function prettyJson(text: string): string {
  const tokens = text.match(TOKEN) ?? [];
  let out = "";
  let depth = 0;
  const newline = () => "\n" + "  ".repeat(depth);
  tokens.forEach((token, i) => {
    if (token === "{" || token === "[") {
      out += token;
      const next = tokens[i + 1];
      if (next !== "}" && next !== "]") {
        depth++;
        out += newline();
      }
    } else if (token === "}" || token === "]") {
      const previous = tokens[i - 1];
      if (previous !== "{" && previous !== "[") {
        depth--;
        out += newline();
      }
      out += token;
    } else if (token === ",") out += "," + newline();
    else if (token === ":") out += ": ";
    else out += token;
  });
  return out;
}

interface Field {
  name: string;
  /** Token range of the value. The name is at start - 2. */
  start: number;
  end: number;
}

function topLevelFields(tokens: string[]): Field[] {
  const fields: Field[] = [];
  let i = 1;
  while (i < tokens.length - 1) {
    const start = i + 2;
    let end = start;
    let nested = 0;
    do {
      const token = tokens[end]!;
      if (token === "{" || token === "[") nested++;
      if (token === "}" || token === "]") nested--;
      end++;
    } while (nested > 0);
    fields.push({ name: JSON.parse(tokens[i]!), start, end });
    i = end + 1;
  }
  return fields;
}

/** Top-level fields in text order with their values as JSON text. If a name repeats, the last one counts, as in JSON.parse. */
export function readFields(text: string): Map<string, string> {
  parseObject(text);
  const tokens = text.match(TOKEN) ?? [];
  return new Map(topLevelFields(tokens).map(({ name, start, end }) => [name, tokens.slice(start, end).join("")]));
}

/** Sets a top-level field and leaves all other values untouched. */
export function setField(text: string, name: string, value: unknown): string {
  return setFieldJson(text, name, JSON.stringify(value));
}

/** Like setField, but takes the value as JSON text so that large numbers are not rounded. */
export function setFieldJson(text: string, name: string, json: string): string {
  parseObject(text);
  const tokens = text.match(TOKEN) ?? [];
  const field = topLevelFields(tokens).findLast((f) => f.name === name);
  if (field) tokens.splice(field.start, field.end - field.start, json);
  else tokens.splice(-1, 0, ...(tokens.length > 2 ? [","] : []), JSON.stringify(name), ":", json);
  return prettyJson(tokens.join(""));
}

export function removeField(text: string, name: string): string {
  parseObject(text);
  const tokens = text.match(TOKEN) ?? [];
  const kept = topLevelFields(tokens)
    .filter((f) => f.name !== name)
    .map((f) => tokens.slice(f.start - 2, f.end).join(""));
  return prettyJson(`{${kept.join(",")}}`);
}
