// SPEC-2.0 §3 primitive bindings: ChaCha20-Poly1305 (IETF), the ML-KEM-1024 wrapper, input copies and op counts.
import { describe, expect, it } from "vitest";
import { ml_kem512, ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import * as p from "../../src/primitives.js";
import { expectCode, hex, readJson, toHex } from "../helpers.js";

interface Wy<T> {
  numberOfTests: number;
  testGroups: ({ tests: T[] } & Record<string, unknown>)[];
}

const seedOf = (b: number) => new Uint8Array(64).fill(b);

describe("ChaCha20-Poly1305 (RFC 8439)", () => {
  it("RFC 8439 §2.8.2 known answer", () => {
    const key = hex(
      "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    );
    const nonce = hex("070000004041424344454647");
    const aad = hex("50515253c0c1c2c3c4c5c6c7");
    const pt = new TextEncoder().encode(
      "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
    );
    const sealed = p.chachaSeal(key, nonce, pt, aad);
    expect(toHex(sealed.subarray(0, 16))).toBe(
      "d31a8d34648e60db7b86afbc53ef7ec2",
    );
    expect(toHex(sealed.subarray(sealed.length - 16))).toBe(
      "1ae10b594f09e26a7e902ecbd0600691",
    );
    expect(p.chachaOpen(key, nonce, sealed, aad)).toEqual(pt);
  });

  it("wycheproof chacha20_poly1305_test.json", () => {
    const w = readJson<
      Wy<{
        tcId: number;
        key: string;
        iv: string;
        aad: string;
        msg: string;
        ct: string;
        tag: string;
        result: string;
      }>
    >("./data/wycheproof/chacha20_poly1305_test.json");
    let n = 0;
    for (const g of w.testGroups)
      for (const t of g.tests) {
        n++;
        const opened = p.chachaOpen(
          hex(t.key),
          hex(t.iv),
          hex(t.ct + t.tag),
          hex(t.aad),
        );
        if (t.result === "valid") {
          expect(toHex(opened!), `tcId ${t.tcId}`).toBe(t.msg);
          expect(
            toHex(p.chachaSeal(hex(t.key), hex(t.iv), hex(t.msg), hex(t.aad))),
          ).toBe(t.ct + t.tag);
        } else expect(opened, `tcId ${t.tcId}`).toBeNull();
      }
    expect(n).toBe(w.numberOfTests);
  });

  it("only a 12-byte nonce opens", () => {
    const key = new Uint8Array(32).fill(1);
    const nonce = new Uint8Array(12).fill(2);
    const ct = p.chachaSeal(
      key,
      nonce,
      new Uint8Array([1, 2, 3]),
      new Uint8Array(),
    );
    expect(
      p.chachaOpen(key, new Uint8Array(24).fill(2), ct, new Uint8Array()),
    ).toBeNull();
  });

  it("each open counts one aeadOpen, failed or not", () => {
    const key = new Uint8Array(32);
    const nonce = new Uint8Array(12);
    const ct = p.chachaSeal(key, nonce, new Uint8Array(1), new Uint8Array());
    const before = p.ops.aeadOpen;
    p.chachaOpen(key, nonce, ct, new Uint8Array());
    p.chachaOpen(key, nonce, ct, new Uint8Array([1]));
    expect(p.ops.aeadOpen - before).toBe(2);
  });
});

describe("ML-KEM-1024 wrapper", () => {
  it("keygen is deterministic in the 64-byte seed and returns FIPS 203 sizes", () => {
    const a = p.kemKeygen(seedOf(1));
    expect(a.ek).toHaveLength(1568);
    expect(a.dk).toHaveLength(3168);
    expect(p.kemKeygen(seedOf(1))).toEqual(a);
    expect(toHex(p.kemKeygen(seedOf(2)).ek)).not.toBe(toHex(a.ek));
  });

  it("encaps/decaps agree; a flipped ciphertext bit yields a different key and no error", () => {
    const { ek, dk } = p.kemKeygen(seedOf(3));
    const m = new Uint8Array(32).fill(9);
    const { ct, ss } = p.kemEncaps(ek, m);
    expect(ct).toHaveLength(1568);
    expect(ss).toHaveLength(32);
    expect(p.kemEncaps(ek, m)).toEqual({ ct, ss });
    expect(p.kemDecaps(dk, ct)).toEqual(ss);
    const bad = Uint8Array.from(ct);
    bad[0]! ^= 1;
    const rej = p.kemDecaps(dk, bad);
    expect(rej).toHaveLength(32);
    expect(toHex(rej)).not.toBe(toHex(ss));
  });

  it("FIPS 203 §7.2 encapsulation-key check → E2EE_INVALID_KEY", () => {
    const { ek } = p.kemKeygen(seedOf(4));
    expect(p.kemEkValid(ek)).toBe(true);
    const m = new Uint8Array(32);
    // Coefficient 0 set to q = 3329 (low 12 bits of bytes 0..1).
    const q0 = Uint8Array.from(ek);
    q0[0] = 3329 & 0xff;
    q0[1] = (q0[1]! & 0xf0) | (3329 >> 8);
    expect(p.kemEkValid(q0)).toBe(false);
    expectCode(() => p.kemEncaps(q0, m), "E2EE_INVALID_KEY");
    // Coefficient 1 set to 4095 (high 12 bits of bytes 1..2).
    const q1 = Uint8Array.from(ek);
    q1[1] = q1[1]! | 0xf0;
    q1[2] = 0xff;
    expect(p.kemEkValid(q1)).toBe(false);
    expectCode(() => p.kemEncaps(q1, m), "E2EE_INVALID_KEY");
    // The last coefficient of the last polynomial (bytes 1534..1535).
    const last = Uint8Array.from(ek);
    last[1534] = 0xff;
    last[1535] = 0xff;
    expect(p.kemEkValid(last)).toBe(false);
    // The 32-byte rho after the polynomials is not range-checked.
    const rho = Uint8Array.from(ek);
    rho.fill(0xff, 1536);
    expect(p.kemEkValid(rho)).toBe(true);
    // 3328 is the largest reduced value.
    const top = Uint8Array.from(ek);
    top[0] = 3328 & 0xff;
    top[1] = (top[1]! & 0xf0) | (3328 >> 8);
    expect(p.kemEkValid(top)).toBe(true);
    for (const len of [0, 1567, 1569])
      expect(p.kemEkValid(new Uint8Array(len))).toBe(false);
    expectCode(() => p.kemEncaps(ek.subarray(1), m), "E2EE_INVALID_KEY");
  });

  it("parameter set is ML-KEM-1024 only: smaller-set keys and ciphertexts never pass", () => {
    // A server (or a bug) substituting an ML-KEM-768 or -512 key is a downgrade; the length check stops it
    // before any lattice arithmetic. The same 64-byte seed must not give a 768 key.
    const seed = seedOf(10);
    const m = new Uint8Array(32);
    for (const small of [ml_kem768, ml_kem512]) {
      const ek = small.keygen(seed).publicKey;
      expect(p.kemEkValid(ek)).toBe(false);
      expectCode(() => p.kemEncaps(ek, m), "E2EE_INVALID_KEY");
      const { cipherText } = small.encapsulate(ek, m);
      expect(() => p.kemDecaps(p.kemKeygen(seed).dk, cipherText)).toThrow();
    }
    expect(toHex(p.kemKeygen(seed).ek)).not.toContain(
      toHex(ml_kem768.keygen(seed).publicKey.subarray(1152)),
    );
  });

  it("wrong-length seed, m or ciphertext → E2EE_INVALID_INPUT, uncounted", () => {
    const { ek, dk } = p.kemKeygen(seedOf(11));
    const s = { ...p.ops };
    expectCode(() => p.kemKeygen(new Uint8Array(63)), "E2EE_INVALID_INPUT");
    expectCode(() => p.kemEncaps(ek, new Uint8Array(31)), "E2EE_INVALID_INPUT");
    expectCode(
      () => p.kemDecaps(dk, new Uint8Array(1567)),
      "E2EE_INVALID_INPUT",
    );
    expect([p.ops.kemKeygen, p.ops.kemEncaps, p.ops.kemDecaps]).toEqual([
      s.kemKeygen,
      s.kemEncaps,
      s.kemDecaps,
    ]);
  });

  it("counts kemKeygen, kemEncaps and kemDecaps", () => {
    const s = { ...p.ops };
    const { ek, dk } = p.kemKeygen(seedOf(5));
    const { ct } = p.kemEncaps(ek, new Uint8Array(32));
    p.kemDecaps(dk, ct);
    p.kemDecaps(dk, ct);
    expect(p.ops.kemKeygen - s.kemKeygen).toBe(1);
    expect(p.ops.kemEncaps - s.kemEncaps).toBe(1);
    expect(p.ops.kemDecaps - s.kemDecaps).toBe(2);
    p.kemEkValid(ek);
    expect(p.ops.kemKeygen - s.kemKeygen).toBe(1);
  });
});

describe("inputs are copied (noble-post-quantum #58)", () => {
  const same = (a: Uint8Array, b: Uint8Array) => a.buffer === b.buffer;

  it("no primitive mutates or aliases its inputs", () => {
    const seed = seedOf(6);
    const seedCopy = Uint8Array.from(seed);
    const { ek, dk } = p.kemKeygen(seed);
    expect(seed).toEqual(seedCopy);
    expect(same(ek, seed) || same(dk, seed)).toBe(false);

    const m = new Uint8Array(32).fill(7);
    const ekCopy = Uint8Array.from(ek);
    const { ct, ss } = p.kemEncaps(ek, m);
    expect(ek).toEqual(ekCopy);
    expect(m).toEqual(new Uint8Array(32).fill(7));

    const dkCopy = Uint8Array.from(dk);
    const ctCopy = Uint8Array.from(ct);
    expect(p.kemDecaps(dk, ct)).toEqual(ss);
    expect(dk).toEqual(dkCopy);
    expect(ct).toEqual(ctCopy);

    const key = new Uint8Array(32).fill(1);
    const nonce = new Uint8Array(12).fill(2);
    const pt = new Uint8Array([1, 2, 3]);
    const aad = new Uint8Array([4]);
    const sealed = p.chachaSeal(key, nonce, pt, aad);
    const opened = p.chachaOpen(key, nonce, sealed, aad)!;
    expect(same(opened, sealed) || same(sealed, pt)).toBe(false);
    expect([key, nonce, pt, aad]).toEqual([
      new Uint8Array(32).fill(1),
      new Uint8Array(12).fill(2),
      new Uint8Array([1, 2, 3]),
      new Uint8Array([4]),
    ]);
  });

  it("a caller mutating an input after the call cannot change a result", () => {
    const seed = seedOf(8);
    const { ek } = p.kemKeygen(seed);
    const ek0 = Uint8Array.from(ek);
    seed.fill(0);
    expect(ek).toEqual(ek0);
  });
});
