export type Family = "hmac" | "rsa" | "ec" | "eddsa";

export interface Algorithm {
  name: string;
  family: Family;
  description: string;
  /** Parameters for importKey and generateKey. */
  key: RsaHashedImportParams | EcKeyImportParams | HmacImportParams | { name: "Ed25519" };
  /** Parameters for sign and verify. */
  sign: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
  /** Minimum secret length in bytes per RFC 7518 (HMAC only). */
  minSecretBytes?: number;
}

const SIZES = [256, 384, 512] as const;
const CURVES = { 256: "P-256", 384: "P-384", 512: "P-521" } as const;

export const ALGORITHMS: Algorithm[] = [
  ...SIZES.map((size): Algorithm => ({
    name: `HS${size}`,
    family: "hmac",
    description: `HMAC with SHA-${size}`,
    key: { name: "HMAC", hash: `SHA-${size}` },
    sign: { name: "HMAC" },
    minSecretBytes: size / 8,
  })),
  ...SIZES.map((size): Algorithm => ({
    name: `RS${size}`,
    family: "rsa",
    description: `RSA PKCS#1 v1.5 with SHA-${size}`,
    key: { name: "RSASSA-PKCS1-v1_5", hash: `SHA-${size}` },
    sign: { name: "RSASSA-PKCS1-v1_5" },
  })),
  ...SIZES.map((size): Algorithm => ({
    name: `PS${size}`,
    family: "rsa",
    description: `RSA-PSS with SHA-${size}`,
    key: { name: "RSA-PSS", hash: `SHA-${size}` },
    sign: { name: "RSA-PSS", saltLength: size / 8 },
  })),
  ...SIZES.map((size): Algorithm => ({
    name: `ES${size}`,
    family: "ec",
    description: `ECDSA on ${CURVES[size]} with SHA-${size}`,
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
