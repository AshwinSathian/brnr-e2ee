/** The one suite of brnr-e2ee 2.0 (SPEC-2.0 §0, §3.1). */
export const SUITE = "x25519-mlkem1024-chacha20poly1305-sha256-v3" as const;
export type SuiteId = typeof SUITE;
export const SUITES: readonly SuiteId[] = Object.freeze([SUITE]);

/** Fixed byte lengths (SPEC-2.0 §3, §4.1). Not public. */
export const LEN = Object.freeze({
  key: 32,
  kemEk: 1568,
  kemCt: 1568,
  kemSeed: 64,
  psk: 32,
  commitment: 32,
  nonce: 12,
  digest: 32,
});

/** Limits (SPEC-2.0 §15). Changing a wire limit is a new suite. */
export const LIMITS = Object.freeze({
  MAX_PLAINTEXT_BYTES: 8192,
  PADDING_BUCKETS: Object.freeze([
    64,
    128,
    256,
    512,
    1024,
    2048,
    4096,
    8192 + 4,
  ] as const),
  MAX_WIRE_BYTES: 16384,
  MAX_SKIP: 1000,
  MAX_SKIPPED_KEYS: 2000,
  SKIPPED_KEY_TTL_MS: 30 * 24 * 60 * 60 * 1000,
  MAX_PREV_REMOTE_DH: 64,
  FINGERPRINT_ITERATIONS: 5200,
  SAFETY_NUMBER_DIGITS: 60,
  SAFETY_NUMBER_VERSION: 2,
  MAX_ID_BYTES: 128,
  MAX_INT: 2 ** 31 - 1,
  FUTURE_STAMP_TOLERANCE_MS: 24 * 60 * 60 * 1000,
});
