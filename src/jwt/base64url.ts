export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(text: string): Uint8Array<ArrayBuffer> {
  const bad = text.match(/[^A-Za-z0-9_-]/);
  if (bad) throw new Error(`The character “${bad[0]}” is not allowed in Base64URL.`);
  if (text.length % 4 === 1) throw new Error("The length does not fit Base64URL. Some characters are probably missing.");
  return base64ToBytes(text.replace(/-/g, "+").replace(/_/g, "/"));
}

export function base64ToBytes(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

export function textToBase64Url(text: string): string {
  return bytesToBase64Url(new TextEncoder().encode(text));
}

export function base64UrlToText(text: string): string {
  const bytes = base64UrlToBytes(text);
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Error("The content is not valid UTF-8 text.");
  }
}
