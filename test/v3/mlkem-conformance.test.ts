// ML-KEM-1024 conformance of the pinned @noble/post-quantum through src/primitives.ts (SPEC-2.0 §19):
// NIST ACVP, Wycheproof, C2SP CCTV, and a differential check against node:crypto (OpenSSL 3.5).
import { gunzipSync } from "node:zlib";
import { readFileSync } from "node:fs";
import * as nodeCrypto from "node:crypto";
import { describe, expect, it } from "vitest";
import * as p from "../../src/primitives.js";
import { E2eeError } from "../../src/errors.js";
import { hex, readJson, toHex } from "../helpers.js";

interface Acvp<T> {
  testGroups: {
    tgId: number;
    parameterSet: string;
    function?: string;
    tests: T[];
  }[];
}
interface Wy<T> {
  numberOfTests: number;
  testGroups: { tests: T[] }[];
}

/** The E2eeError code `f` throws, "ok" if it returns, or the message of any other error. */
const outcome = (f: () => unknown): string => {
  try {
    f();
    return "ok";
  } catch (e) {
    return e instanceof E2eeError ? e.code : String((e as Error).message);
  }
};

describe("NIST ACVP (ML-KEM-1024)", () => {
  it("ML-KEM-keyGen-FIPS203: KeyGen_internal(d, z)", () => {
    const a = readJson<
      Acvp<{ tcId: number; d: string; z: string; ek: string; dk: string }>
    >("./data/mlkem/acvp-keygen-1024.json");
    let n = 0;
    for (const g of a.testGroups) {
      expect(g.parameterSet).toBe("ML-KEM-1024");
      for (const t of g.tests) {
        n++;
        const { ek, dk } = p.kemKeygen(hex(t.d + t.z));
        expect(toHex(ek), `tcId ${t.tcId}`).toBe(t.ek.toLowerCase());
        expect(toHex(dk), `tcId ${t.tcId}`).toBe(t.dk.toLowerCase());
      }
    }
    expect(n).toBe(25);
  });

  it("ML-KEM-encapDecap-FIPS203: encapsulation, decapsulation and key checks", () => {
    type T = {
      tcId: number;
      testPassed?: boolean;
      ek: string;
      dk: string;
      c: string;
      k: string;
      m: string;
    };
    const a = readJson<Acvp<T>>("./data/mlkem/acvp-encapdecap-1024.json");
    const seen = new Map<string, number>();
    for (const g of a.testGroups) {
      expect(g.parameterSet).toBe("ML-KEM-1024");
      for (const t of g.tests) {
        seen.set(g.function!, (seen.get(g.function!) ?? 0) + 1);
        const id = `tg ${g.tgId} tcId ${t.tcId}`;
        if (g.function === "encapsulation") {
          const { ct, ss } = p.kemEncaps(hex(t.ek), hex(t.m));
          expect(toHex(ct), id).toBe(t.c.toLowerCase());
          expect(toHex(ss), id).toBe(t.k.toLowerCase());
        } else if (g.function === "decapsulation") {
          expect(toHex(p.kemDecaps(hex(t.dk), hex(t.c))), id).toBe(
            t.k.toLowerCase(),
          );
        } else if (g.function === "encapsulationKeyCheck") {
          expect(p.kemEkValid(hex(t.ek)), id).toBe(t.testPassed);
        } else if (g.function === "decapsulationKeyCheck") {
          // A dk never comes from outside the library (it is derived from kemSeed), but a dk that fails
          // the FIPS 203 §7.3 check must not decapsulate.
          const ct = new Uint8Array(1568);
          expect(
            outcome(() => p.kemDecaps(hex(t.dk), ct)),
            id,
          ).toBe(t.testPassed ? "ok" : "E2EE_INVALID_STATE");
        } else throw new Error(`unexpected function ${g.function}`);
      }
    }
    expect(Object.fromEntries(seen)).toEqual({
      encapsulation: 25,
      decapsulation: 10,
      decapsulationKeyCheck: 10,
      encapsulationKeyCheck: 10,
    });
  });
});

describe("Wycheproof (Apache-2.0 test data)", () => {
  it("mlkem_1024_test.json: keygen from seed, then decapsulation", () => {
    const w = readJson<
      Wy<{
        tcId: number;
        seed: string;
        ek: string;
        c: string;
        K: string;
        result: string;
      }>
    >("./data/wycheproof/mlkem_1024_test.json");
    let n = 0;
    for (const g of w.testGroups)
      for (const t of g.tests) {
        n++;
        const id = `tcId ${t.tcId}`;
        if (t.result === "valid") {
          const { ek, dk } = p.kemKeygen(hex(t.seed));
          expect(toHex(ek), id).toBe(t.ek);
          expect(toHex(p.kemDecaps(dk, hex(t.c))), id).toBe(t.K);
        } else if (t.seed.length !== 128)
          // A seed of the wrong length: the library's schemas reject it before any ML-KEM call, so the
          // primitive only has to refuse it (noble's own length check).
          expect(
            outcome(() => p.kemKeygen(hex(t.seed))),
            id,
          ).toMatch(/"seed" expected Uint8Array of length 64/);
        else
          expect(
            outcome(() => p.kemDecaps(p.kemKeygen(hex(t.seed)).dk, hex(t.c))),
            id,
          ).toBe("E2EE_INVALID_INPUT");
      }
    expect(n).toBe(w.numberOfTests);
  });

  it("mlkem_1024_encaps_test.json: Encaps_internal, modulus overflow → E2EE_INVALID_KEY", () => {
    const w = readJson<
      Wy<{
        tcId: number;
        m: string;
        ek: string;
        c: string;
        K: string;
        result: string;
      }>
    >("./data/wycheproof/mlkem_1024_encaps_test.json");
    let n = 0;
    for (const g of w.testGroups)
      for (const t of g.tests) {
        n++;
        const id = `tcId ${t.tcId}`;
        if (t.result === "valid") {
          const { ct, ss } = p.kemEncaps(hex(t.ek), hex(t.m));
          expect(toHex(ct), id).toBe(t.c);
          expect(toHex(ss), id).toBe(t.K);
        } else {
          expect(p.kemEkValid(hex(t.ek)), id).toBe(false);
          try {
            p.kemEncaps(hex(t.ek), hex(t.m));
            expect.unreachable(id);
          } catch (e) {
            expect((e as E2eeError).code, id).toBe("E2EE_INVALID_KEY");
          }
        }
      }
    expect(n).toBe(w.numberOfTests);
  });

  it("mlkem_1024_keygen_seed_test.json", () => {
    const w = readJson<
      Wy<{ tcId: number; seed: string; ek: string; dk: string }>
    >("./data/wycheproof/mlkem_1024_keygen_seed_test.json");
    let n = 0;
    for (const g of w.testGroups)
      for (const t of g.tests) {
        n++;
        const { ek, dk } = p.kemKeygen(hex(t.seed));
        expect(toHex(ek), `tcId ${t.tcId}`).toBe(t.ek);
        expect(toHex(dk), `tcId ${t.tcId}`).toBe(t.dk);
      }
    expect(n).toBe(w.numberOfTests);
  });

  it("mlkem_1024_semi_expanded_decaps_test.json", () => {
    const w = readJson<
      Wy<{ tcId: number; dk: string; c: string; K: string; result: string }>
    >("./data/wycheproof/mlkem_1024_semi_expanded_decaps_test.json");
    let n = 0;
    for (const g of w.testGroups)
      for (const t of g.tests) {
        n++;
        const id = `tcId ${t.tcId}`;
        if (t.result === "valid")
          expect(toHex(p.kemDecaps(hex(t.dk), hex(t.c))), id).toBe(t.K);
        else
          expect(
            outcome(() => p.kemDecaps(hex(t.dk), hex(t.c))),
            id,
          ).toBe(
            t.c.length === 3136 ? "E2EE_INVALID_STATE" : "E2EE_INVALID_INPUT",
          );
      }
    expect(n).toBe(w.numberOfTests);
  });
});

describe("C2SP CCTV (CC0 test data)", () => {
  const kv = (file: string): Record<string, string>[] => {
    const out: Record<string, string>[] = [];
    let cur: Record<string, string> = {};
    for (const line of readFileSync(
      new URL(file, import.meta.url),
      "utf8",
    ).split("\n")) {
      const m = /^(\w+) = ([0-9a-f]*)$/.exec(line.trim());
      if (!m) continue;
      if (m[1]! in cur) {
        out.push(cur);
        cur = {};
      }
      cur[m[1]!] = m[2]!;
    }
    out.push(cur);
    return out;
  };

  it("modulus: every unreduced coefficient value at every position → E2EE_INVALID_KEY", () => {
    const keys = gunzipSync(
      readFileSync(
        new URL("../data/mlkem/cctv-modulus-1024.txt.gz", import.meta.url),
      ),
    )
      .toString("utf8")
      .split("\n")
      .filter(Boolean);
    expect(keys.length).toBeGreaterThan(1000);
    const m = new Uint8Array(32);
    for (const k of keys) {
      expect(p.kemEkValid(hex(k))).toBe(false);
      try {
        p.kemEncaps(hex(k), m);
        expect.unreachable();
      } catch (e) {
        expect((e as E2eeError).code).toBe("E2EE_INVALID_KEY");
      }
    }
  });

  it("strcmp: a ciphertext with an early zero byte is implicitly rejected", () => {
    const [t] = kv("../data/mlkem/cctv-strcmp-1024.txt");
    expect(toHex(p.kemDecaps(hex(t!["dk"]!), hex(t!["c"]!)))).toBe(t!["K"]);
  });
});

// Node 22 (in the CI matrix) ships OpenSSL 3.0 without ML-KEM; `verify` runs this on .nvmrc's Node 24.
const nodeHasMlKem =
  outcome(() => nodeCrypto.generateKeyPairSync("ml-kem-1024" as never)) ===
  "ok";

describe.skipIf(!nodeHasMlKem)("differential: noble vs node:crypto", () => {
  // PKCS#8 with the seed-only private key choice (draft-ietf-lamps-kyber-certificates): [0] IMPLICIT OCTET STRING (64).
  const pkcs8FromSeed = (seed: Uint8Array): Buffer =>
    Buffer.concat([hex("3054020100300b060960864801650304040304428040"), seed]);

  it("equal kemEk from the same seed, and node decapsulates noble's ciphertext", () => {
    for (let i = 0; i < 16; i++) {
      const seed = nodeCrypto.randomBytes(64);
      const key = nodeCrypto.createPrivateKey({
        key: pkcs8FromSeed(seed),
        format: "der",
        type: "pkcs8",
      });
      const spki = nodeCrypto
        .createPublicKey(key)
        .export({ format: "der", type: "spki" });
      const { ek } = p.kemKeygen(seed);
      expect(toHex(spki.subarray(spki.length - 1568))).toBe(toHex(ek));
      const { ct, ss } = p.kemEncaps(ek, nodeCrypto.randomBytes(32));
      expect(toHex(nodeCrypto.decapsulate(key, ct))).toBe(toHex(ss));
    }
  });
});
