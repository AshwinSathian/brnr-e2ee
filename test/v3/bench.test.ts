// SPEC-2.0 §15 counted-operation budget, and a wall-clock gate.
// BENCH_RECORD=1 npx vitest run test/v3/bench.test.ts   re-records the wall-clock baseline (owner's laptop).
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ops } from "../../src/primitives.js";
import type { SessionState } from "../../src/v3/types.js";
import { adOf, CONV, found, pair, party, receive, send } from "./helpers.js";

const BASELINE = new URL("./data/bench-baseline.json", import.meta.url);
const snapshot = () => ({ ...ops });
const diff = (a: typeof ops, b: typeof ops) =>
  Object.fromEntries(
    Object.keys(a).map((k) => [
      k,
      b[k as keyof typeof ops] - a[k as keyof typeof ops],
    ]),
  ) as typeof ops;
/** Minimum of five runs, to damp noise from parallel test workers. */
const time = (f: () => unknown): number => {
  let best = Infinity;
  for (let i = 0; i < 5; i++) {
    const t = performance.now();
    f();
    best = Math.min(best, performance.now() - t);
  }
  return best;
};

/** B holds a state for which A's last message needs 1,000 skips, a DH ratchet and 1,000 more. */
function worstCase() {
  const { a, b } = pair("bench");
  receive(b, a, send(a, b, "m0"));
  for (let i = 0; i < 1000; i++) send(a, b, "dropped on X");
  receive(a, b, send(b, a, "reply"));
  for (let i = 0; i < 1000; i++) send(a, b, "dropped on Y");
  const worst = send(a, b, "n = 1000, pn = 1001");
  return { a, b, worst };
}

/** A fresh founding message for B to accept. */
function founding() {
  const a = party("bench-fa");
  const b = party("bench-fb");
  found(a, b);
  const m = send(a, b, "founding");
  const accept = () =>
    b.e.acceptSession({
      conversationId: CONV,
      self: b.device,
      message: m,
      lookupPrekey: (id) => b.prekeys.get(id),
    });
  return { accept };
}

describe("SPEC-2.0 §15 budget", () => {
  it("accept + worst-case decrypt: 2,004 KDF_CK, 5 HKDF, 7 X25519, 1 keygen, 1 decaps, 1 AEAD", () => {
    const { a, b, worst } = worstCase();
    const { accept } = founding();
    expect(worst.header).toMatchObject({ n: 1000, pn: 1001 });
    const s0 = snapshot();
    accept();
    const s1 = snapshot();
    const r = b.e.decrypt({
      state: b.state!,
      message: worst,
      expectedAd: adOf(a, b),
    });
    const s2 = snapshot();
    const acc = diff(s0, s1);
    const dec = diff(s1, s2);
    expect(acc).toEqual({
      kdfCk: 0,
      hkdf: 2,
      x25519: 4,
      aeadOpen: 0,
      kemKeygen: 1,
      kemEncaps: 0,
      kemDecaps: 1,
    });
    expect(dec).toEqual({
      kdfCk: 2001,
      hkdf: 3,
      x25519: 3,
      aeadOpen: 1,
      kemKeygen: 0,
      kemEncaps: 0,
      kemDecaps: 0,
    });
    const total = diff(s0, s2);
    expect(total.kdfCk).toBeLessThanOrEqual(2004);
    expect(total.hkdf).toBeLessThanOrEqual(5);
    expect(total.x25519).toBeLessThanOrEqual(7);
    expect([total.kemKeygen, total.kemDecaps, total.aeadOpen]).toEqual([
      1, 1, 1,
    ]);
    expect(new TextDecoder().decode(r.plaintext)).toBe("n = 1000, pn = 1001");
  });

  it("initiateSession: one encapsulation, no keygen", () => {
    const a = party("bench-ia");
    const b = party("bench-ib");
    const s0 = snapshot();
    found(a, b);
    // found() also runs B's generatePrekey (no KEM op), buildBundle and createInvite (one keygen each).
    expect(diff(s0, snapshot())).toMatchObject({
      kemKeygen: 2,
      kemEncaps: 1,
      kemDecaps: 0,
    });
  });
});

describe("wall clock (fails above 3× the recorded baseline)", () => {
  it("accept, worst-case decrypt, and 2,000-key state parse/serialize", () => {
    const { a, b, worst } = worstCase();
    const { accept } = founding();
    const tAccept = time(accept);
    const tDecrypt = time(() =>
      b.e.decrypt({ state: b.state!, message: worst, expectedAd: adOf(a, b) }),
    );
    const big = b.e.decrypt({
      state: b.state!,
      message: worst,
      expectedAd: adOf(a, b),
    }).state;
    const text = b.e.serializeState(big);
    const j = JSON.parse(text) as { skipped: { keys: unknown[] }[] };
    expect(j.skipped.reduce((n, g) => n + g.keys.length, 0)).toBe(2000);
    let st: SessionState = big;
    const tParse = time(() => (st = b.e.parseState(text)));
    const tSerialize = time(() => b.e.serializeState(st));
    const now = {
      accept: tAccept,
      decrypt: tDecrypt,
      parseState: tParse,
      serializeState: tSerialize,
    };
    if (process.env["BENCH_RECORD"]) {
      writeFileSync(
        BASELINE,
        JSON.stringify(
          {
            recorded: new Date().toISOString(),
            node: process.version,
            ms: now,
          },
          null,
          1,
        ) + "\n",
      );
      return;
    }
    // Skipped under mutation testing, where instrumentation slows everything down.
    if (process.env["BENCH_SKIP_WALLCLOCK"]) return;
    expect(existsSync(BASELINE), "record it with BENCH_RECORD=1").toBe(true);
    const base = (
      JSON.parse(readFileSync(BASELINE, "utf8")) as { ms: typeof now }
    ).ms;
    for (const k of Object.keys(now) as Array<keyof typeof now>)
      expect(now[k], k).toBeLessThanOrEqual(3 * base[k]);
  });
});
