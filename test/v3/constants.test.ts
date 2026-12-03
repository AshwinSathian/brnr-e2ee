// SPEC-2.0 §0, §4.1, §15: the suite, fixed lengths and limits, pinned to their specified values.
// Changing a wire limit is a new suite.
import { expect, it } from "vitest";
import { LEN, LIMITS, SUITE, SUITES } from "../../src/v3/constants.js";

it("LIMITS match SPEC-2.0 §15", () => {
  const H = 60 * 60 * 1000;
  expect({ ...LIMITS, PADDING_BUCKETS: [...LIMITS.PADDING_BUCKETS] }).toEqual({
    MAX_PLAINTEXT_BYTES: 8192,
    PADDING_BUCKETS: [64, 128, 256, 512, 1024, 2048, 4096, 8196],
    MAX_WIRE_BYTES: 16384,
    MAX_SKIP: 1000,
    MAX_SKIPPED_KEYS: 2000,
    SKIPPED_KEY_TTL_MS: 30 * 24 * H,
    MAX_PREV_REMOTE_DH: 64,
    FINGERPRINT_ITERATIONS: 5200,
    SAFETY_NUMBER_DIGITS: 60,
    SAFETY_NUMBER_VERSION: 2,
    MAX_ID_BYTES: 128,
    MAX_INT: 2147483647,
    FUTURE_STAMP_TOLERANCE_MS: 24 * H,
  });
});

it("lengths match SPEC-2.0 §4.1, and the one suite is §0's", () => {
  expect({ ...LEN }).toEqual({
    key: 32,
    kemEk: 1568,
    kemCt: 1568,
    kemSeed: 64,
    psk: 32,
    commitment: 32,
    nonce: 12,
    digest: 32,
  });
  expect(SUITE).toBe("x25519-mlkem1024-chacha20poly1305-sha256-v3");
  expect(SUITES).toEqual([SUITE]);
  expect(
    [LIMITS, LEN, SUITES, LIMITS.PADDING_BUCKETS].every(Object.isFrozen),
  ).toBe(true);
});
