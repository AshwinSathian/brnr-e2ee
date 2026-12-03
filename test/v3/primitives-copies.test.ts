// SPEC-2.0 §3 "Copies": every array handed to noble is a fresh copy (noble-post-quantum #58). noble 0.7.1
// happens not to mutate these inputs, so only spies on the noble calls can tell a copy from the original.
import { describe, expect, it, vi } from "vitest";

const calls: { fn: string; args: unknown[] }[] = [];
const spyAll = <T extends object>(name: string, o: T): T =>
  Object.fromEntries(
    Object.entries(o).map(([k, f]) => [
      k,
      typeof f === "function"
        ? (...args: unknown[]) => {
            calls.push({ fn: `${name}.${k}`, args });
            return (f as (...a: unknown[]) => unknown)(...args);
          }
        : f,
    ]),
  ) as T;

vi.mock("@noble/post-quantum/ml-kem.js", async (orig) => {
  const m = await orig<typeof import("@noble/post-quantum/ml-kem.js")>();
  return { ...m, ml_kem1024: spyAll("ml_kem1024", m.ml_kem1024) };
});
vi.mock("@noble/ciphers/chacha.js", async (orig) => {
  const m = await orig<typeof import("@noble/ciphers/chacha.js")>();
  return {
    ...m,
    chacha20poly1305: (...args: Parameters<typeof m.chacha20poly1305>) => {
      calls.push({ fn: "chacha20poly1305", args });
      return spyAll("cipher", m.chacha20poly1305(...args));
    },
  };
});

const p = await import("../../src/primitives.js");

/** Every Uint8Array argument noble saw is equal to, but not the same object as, one the caller passed. */
function expectCopies(caller: Uint8Array[], run: () => unknown) {
  calls.length = 0;
  run();
  const seen = calls
    .flatMap((c) => c.args)
    .filter((a) => a instanceof Uint8Array);
  expect(seen.length).toBeGreaterThan(0);
  for (const a of seen) {
    expect(
      caller.some((c) => c === a),
      "noble received a caller array",
    ).toBe(false);
    expect(
      caller.some(
        (c) => c.length === a.length && c.every((x, i) => x === a[i]),
      ),
    ).toBe(true);
  }
}

describe("noble receives copies", () => {
  const seed = new Uint8Array(64).fill(3);
  const { ek, dk } = p.kemKeygen(new Uint8Array(64).fill(3));
  const m = new Uint8Array(32).fill(4);
  const { ct } = p.kemEncaps(ek, m);

  it("kemKeygen, kemEncaps, kemDecaps", () => {
    expectCopies([seed], () => p.kemKeygen(seed));
    expectCopies([ek, m], () => p.kemEncaps(ek, m));
    expectCopies([dk, ct], () => p.kemDecaps(dk, ct));
  });

  it("chachaSeal, chachaOpen", () => {
    const key = new Uint8Array(32).fill(1);
    const nonce = new Uint8Array(12).fill(2);
    const pt = new Uint8Array([5, 6, 7]);
    const aad = new Uint8Array([8]);
    const sealed = p.chachaSeal(key, nonce, pt, aad);
    expectCopies([key, nonce, pt, aad], () =>
      p.chachaSeal(key, nonce, pt, aad),
    );
    expectCopies([key, nonce, sealed, aad], () =>
      p.chachaOpen(key, nonce, sealed, aad),
    );
  });
});
