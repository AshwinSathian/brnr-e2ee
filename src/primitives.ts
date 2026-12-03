// The only module that imports @noble/* (SPEC §3, enforced by ESLint).
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { chacha20poly1305, xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import {
  sha256 as nobleSha256,
  sha512 as nobleSha512,
} from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { fail } from "./errors.js";

/** Counted-operation budget units (SPEC §17, SPEC-2.0 §15). Read by the benchmark only. */
export const ops = {
  kdfCk: 0,
  hkdf: 0,
  x25519: 0,
  aeadOpen: 0,
  kemKeygen: 0,
  kemEncaps: 0,
  kemDecaps: 0,
};

/** SPEC-2.0 §3: every array handed to noble is a fresh copy (noble-post-quantum #58). */
const cp = (b: Uint8Array): Uint8Array => new Uint8Array(b);

export const sha256 = (m: Uint8Array): Uint8Array => nobleSha256(cp(m));
export const sha512 = (m: Uint8Array): Uint8Array => nobleSha512(cp(m));
export const hmacSha256 = (k: Uint8Array, m: Uint8Array): Uint8Array =>
  hmac(nobleSha256, cp(k), cp(m));

export function hkdfSha256(
  salt: Uint8Array,
  ikm: Uint8Array,
  info: Uint8Array,
  length: number,
): Uint8Array {
  ops.hkdf++;
  return hkdf(nobleSha256, cp(ikm), cp(salt), cp(info), length);
}

/** `count = false` for input validation, which the SPEC §17 budget excludes. */
export function x25519PublicKey(sk: Uint8Array, count = true): Uint8Array {
  if (count) ops.x25519++;
  return x25519.getPublicKey(cp(sk));
}

/** X25519 with the SPEC §4.2 check: a low-order peer key or an all-zero result → E2EE_INVALID_KEY. */
export function x25519Dh(sk: Uint8Array, pk: Uint8Array): Uint8Array {
  ops.x25519++;
  let out: Uint8Array;
  try {
    // noble 2.x rejects low-order u-coordinates before the ladder; inputs are 32 bytes here.
    out = x25519.getSharedSecret(cp(sk), cp(pk));
  } catch {
    return fail("E2EE_INVALID_KEY", "X25519 result is all zero");
  }
  // Unreachable with noble 2.4.0, which rejects low-order inputs before the ladder (above).
  // Kept as the SPEC §4.2 all-zero check in case that behaviour changes.
  // Stryker disable all: unreachable, see above
  let acc = 0;
  for (const b of out) acc |= b;
  if (acc === 0) fail("E2EE_INVALID_KEY", "X25519 result is all zero");
  // Stryker restore all
  return out;
}

export const ed25519PublicKey = (seed: Uint8Array): Uint8Array =>
  ed25519.getPublicKey(cp(seed));

export const ed25519Sign = (seed: Uint8Array, msg: Uint8Array): Uint8Array =>
  ed25519.sign(cp(msg), cp(seed));

/** Strict RFC 8032 verification (zip215: false). Never throws. */
export function ed25519Verify(
  sig: Uint8Array,
  msg: Uint8Array,
  pk: Uint8Array,
): boolean {
  try {
    return ed25519.verify(cp(sig), cp(msg), cp(pk), { zip215: false });
  } catch {
    return false;
  }
}

/** SPEC §4.2: the key decodes strictly to a point that is not of small order. */
export function ed25519PublicKeyValid(pk: Uint8Array): boolean {
  try {
    return !ed25519.Point.fromBytes(cp(pk), false).isSmallOrder();
  } catch {
    return false;
  }
}

export function aeadSeal(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  return xchacha20poly1305(cp(key), cp(nonce), cp(aad)).encrypt(cp(plaintext));
}

/** Returns null on authentication failure. */
export function aeadOpen(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Uint8Array | null {
  ops.aeadOpen++;
  try {
    return xchacha20poly1305(cp(key), cp(nonce), cp(aad)).decrypt(
      cp(ciphertext),
    );
  } catch {
    return null;
  }
}

/** ChaCha20-Poly1305, RFC 8439 (SPEC-2.0 §7.3). The caller supplies a 12-byte nonce. */
export function chachaSeal(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Uint8Array {
  return chacha20poly1305(cp(key), cp(nonce), cp(aad)).encrypt(cp(plaintext));
}

/** Returns null on authentication failure or a nonce that is not 12 bytes. */
export function chachaOpen(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Uint8Array | null {
  ops.aeadOpen++;
  try {
    return chacha20poly1305(cp(key), cp(nonce), cp(aad)).decrypt(
      cp(ciphertext),
    );
  } catch {
    return null;
  }
}

const KEM_EK_BYTES = 1568;
const KEM_CT_BYTES = 1568;
const KEM_SEED_BYTES = 64;
const KEM_Q = 3329;

/**
 * FIPS 203 §7.2 encapsulation-key check: the length, and every 12-bit coefficient of the
 * 4 × 256 encoded polynomials (the first 1,536 bytes) is below q. The 32-byte rho is not checked.
 */
export function kemEkValid(ek: Uint8Array): boolean {
  if (ek.length !== KEM_EK_BYTES) return false;
  for (let i = 0; i < KEM_EK_BYTES - 32; i += 3) {
    const b0 = ek[i] as number;
    const b1 = ek[i + 1] as number;
    const b2 = ek[i + 2] as number;
    if ((b0 | ((b1 & 0x0f) << 8)) >= KEM_Q || ((b1 >> 4) | (b2 << 4)) >= KEM_Q)
      return false;
  }
  return true;
}

/** ML-KEM-1024 KeyGen_internal(d, z) with seed = d ‖ z (64 bytes). `dk` never leaves memory. */
export function kemKeygen(seed: Uint8Array): {
  ek: Uint8Array;
  dk: Uint8Array;
} {
  if (seed.length !== KEM_SEED_BYTES)
    return fail("E2EE_INVALID_INPUT", "ML-KEM seed length");
  ops.kemKeygen++;
  const { publicKey, secretKey } = ml_kem1024.keygen(cp(seed));
  return { ek: publicKey, dk: secretKey };
}

/** ML-KEM-1024 Encaps_internal(ek, m). A key failing the §7.2 check → E2EE_INVALID_KEY. */
export function kemEncaps(
  ek: Uint8Array,
  m: Uint8Array,
): { ct: Uint8Array; ss: Uint8Array } {
  if (!kemEkValid(ek))
    return fail("E2EE_INVALID_KEY", "ML-KEM encapsulation key fails the check");
  if (m.length !== 32) return fail("E2EE_INVALID_INPUT", "ML-KEM m length");
  ops.kemEncaps++;
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(cp(ek), cp(m));
  return { ct: cipherText, ss: sharedSecret };
}

/**
 * ML-KEM-1024 Decaps_internal. A wrong ciphertext of the right length never fails: it gives the
 * implicit-rejection key (SPEC-2.0 §3). A ciphertext of the wrong length → E2EE_INVALID_INPUT (§4.1),
 * and a `dk` that fails the FIPS 203 §7.3 check → E2EE_INVALID_STATE; callers derive `dk` from a
 * validated seed, so the second cannot happen without a bug.
 */
export function kemDecaps(dk: Uint8Array, ct: Uint8Array): Uint8Array {
  if (ct.length !== KEM_CT_BYTES)
    return fail("E2EE_INVALID_INPUT", "ML-KEM ciphertext length");
  ops.kemDecaps++;
  try {
    return ml_kem1024.decapsulate(cp(ct), cp(dk));
  } catch {
    return fail(
      "E2EE_INVALID_STATE",
      "ML-KEM decapsulation key fails the check",
    );
  }
}

/** Constant time for equal lengths; lengths are not secret. */
export function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let acc = 0;
  for (let i = 0; i < a.length; i++) acc |= (a[i] as number) ^ (b[i] as number);
  return acc === 0;
}
