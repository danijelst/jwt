/**
 * JSON is reformatted as text here instead of through JSON.parse/stringify.
 * Otherwise large numbers (such as 64-bit IDs) would be rounded, and the
 * debugger would show or sign something other than what the token contains.
 */
const TOKEN = /"(?:\\.|[^"\\])*"|[{}[\]:,]|[^\s{}[\]:,"]+/g;

export type JsonObject = Record<string, unknown>;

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

/** Sets a top-level field and leaves all other values untouched. */
export function setField(text: string, name: string, value: unknown): string {
  parseObject(text);
  const tokens = text.match(TOKEN) ?? [];
  const literal = JSON.stringify(value);
  let depth = 0;
  let start = -1;
  let end = -1;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i]!;
    if (depth === 1 && tokens[i + 1] === ":" && token.startsWith('"') && JSON.parse(token) === name) {
      start = i + 2;
      end = start;
      let nested = 0;
      do {
        const t = tokens[end]!;
        if (t === "{" || t === "[") nested++;
        if (t === "}" || t === "]") nested--;
        end++;
      } while (nested > 0);
      i = end - 1;
      continue;
    }
    if (token === "{" || token === "[") depth++;
    if (token === "}" || token === "]") depth--;
  }
  if (start >= 0) tokens.splice(start, end - start, literal);
  else tokens.splice(-1, 0, ...(tokens.length > 2 ? [","] : []), JSON.stringify(name), ":", literal);
  return prettyJson(tokens.join(""));
}
