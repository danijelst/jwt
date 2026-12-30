export type Family = "hmac" | "rsa" | "ec" | "eddsa";

export interface Algorithm {
  name: string;
  family: Family;
  description: string;
  /** Parameter für importKey und generateKey. */
  key: RsaHashedImportParams | EcKeyImportParams | HmacImportParams | { name: "Ed25519" };
  /** Parameter für sign und verify. */
  sign: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
  /** Mindestlänge des Secrets in Bytes nach RFC 7518 (nur HMAC). */
  minSecretBytes?: number;
}

const SIZES = [256, 384, 512] as const;
const CURVES = { 256: "P-256", 384: "P-384", 512: "P-521" } as const;

export const ALGORITHMS: Algorithm[] = [
  ...SIZES.map((size): Algorithm => ({
    name: `HS${size}`,
    family: "hmac",
    description: `HMAC mit SHA-${size}`,
    key: { name: "HMAC", hash: `SHA-${size}` },
    sign: { name: "HMAC" },
    minSecretBytes: size / 8,
  })),
  ...SIZES.map((size): Algorithm => ({
    name: `RS${size}`,
    family: "rsa",
    description: `RSA PKCS#1 v1.5 mit SHA-${size}`,
    key: { name: "RSASSA-PKCS1-v1_5", hash: `SHA-${size}` },
    sign: { name: "RSASSA-PKCS1-v1_5" },
  })),
  ...SIZES.map((size): Algorithm => ({
    name: `PS${size}`,
    family: "rsa",
    description: `RSA-PSS mit SHA-${size}`,
    key: { name: "RSA-PSS", hash: `SHA-${size}` },
    sign: { name: "RSA-PSS", saltLength: size / 8 },
  })),
  ...SIZES.map((size): Algorithm => ({
    name: `ES${size}`,
    family: "ec",
    description: `ECDSA auf ${CURVES[size]} mit SHA-${size}`,
    key: { name: "ECDSA", namedCurve: CURVES[size] },
    sign: { name: "ECDSA", hash: `SHA-${size}` },
  })),
  {
    name: "EdDSA",
    family: "eddsa",
    description: "Ed25519",
    key: { name: "Ed25519" },
    sign: { name: "Ed25519" },
  },
];

export function findAlgorithm(name: unknown): Algorithm | undefined {
  return ALGORITHMS.find((a) => a.name === name);
}
