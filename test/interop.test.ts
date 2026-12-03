// Interop between two independent implementations of SPEC-2.0: the library and scripts/ref/ref.mjs
// (written from the spec text alone, node:crypto only). Random schedules of sends, drops, reordering and
// state reloads, in both roles: every delivered message must decrypt to what was sent, and each side's
// serialized state must survive a parse and re-serialise by the other implementation unchanged.
import { describe, expect, it } from "vitest";
import fc from "fast-check";
import { generateKeyPairSync } from "node:crypto";
import { E2eeError } from "../src/errors.js";
import { kemEncaps } from "../src/primitives.js";
import type { AssociatedData, SessionState } from "../src/types.js";
import { party, RUNS, seedFrom, testClock, toHex } from "./helpers.js";

type Json = Record<string, unknown>;
type Rng = (n: number, purpose: string) => Uint8Array;
type Env = { rng: Rng; now: () => Date };
interface Ref {
  drbg(seedHex: string): (n: number) => Uint8Array;
  generateIdentity(deviceId: string, env: { rng: Rng }): Json;
  generatePrekey(p: Json, env: Env): Json;
  buildBundle(p: Json): Json;
  createInvite(p: Json): { commitment: string; psk: string };
  initiateSession(
    p: Json,
    env: Env & {
      encaps: (
        ek: Uint8Array,
        m: Uint8Array,
      ) => { kemCt: Uint8Array; SS: Uint8Array };
    },
  ): { state: Json };
  acceptSession(p: Json, env: { now: () => Date }): { state: Json };
  encrypt(p: Json, env: Env): { state: Json; message: Json };
  decrypt(p: Json, env: Env): { state: Json; plaintext: Uint8Array };
  parseState(raw: unknown): Json;
  serializeState(s: Json): string;
}
// A computed path keeps tsc from looking for declarations of the untyped .mjs.
const refPath = "../scripts/ref/ref.mjs";
const R = (await import(refPath)) as Ref;

const CONV = "interop-1";
/** A library engine used only to parse and re-serialise the ref's states. */
const libReader = party("interop-reader").e;
const clock = testClock();

/** One endpoint of a conversation, backed by either implementation. */
interface End {
  id: string;
  hasState(): boolean;
  stateText(): string;
  load(text: string): void;
  send(pt: Uint8Array, to: End): string;
  recv(wire: string, from: End): Uint8Array;
}
const ad = (from: End, to: End): AssociatedData => ({
  conversationId: CONV,
  senderDeviceId: from.id,
  recipientDeviceId: to.id,
});

function libEnd(name: string) {
  const p = party(name, clock);
  let state: SessionState | null = null;
  const end: End = {
    id: p.device.deviceId,
    hasState: () => state !== null,
    stateText: () => p.e.serializeState(state!),
    load: (t) => (state = p.e.parseState(t)),
    send: (pt, to) => {
      const r = p.e.encrypt({ state: state!, plaintext: pt, ad: ad(end, to) });
      state = r.state;
      return JSON.stringify(r.message);
    },
    recv: (wire, from) => {
      const st =
        state ??
        p.e.acceptSession({
          conversationId: CONV,
          self: p.device,
          message: wire as never,
          lookupPrekey: (id) => p.prekeys.get(id),
        });
      const r = p.e.decrypt({
        state: st,
        message: wire as never,
        expectedAd: ad(from, end),
      });
      state = r.state;
      return r.plaintext;
    },
  };
  return {
    end,
    invite: () => {
      const prekey = p.e.generatePrekey({ conversationId: CONV, prekeyId: 1 });
      p.prekeys.set(1, prekey);
      const bundle = p.e.buildBundle({ device: p.device, prekey });
      const inv = p.e.createInvite({ conversationId: CONV, bundle, prekey });
      return { bundle: JSON.stringify(bundle), ...inv };
    },
    join: (bundle: string, commitment: string, psk: string) => {
      state = p.e.initiateSession({
        conversationId: CONV,
        self: p.device,
        peerBundle: bundle as never,
        commitment,
        psk,
      });
    },
  };
}

function refEnd(name: string) {
  const gen = R.drbg(toHex(seedFrom(`ref/${name}`)));
  const env: Env = { rng: (n) => gen(n), now: clock.now };
  const device = R.generateIdentity(name, env);
  const prekeys = new Map<number, Json>();
  let state: Json | null = null;
  const end: End = {
    id: name,
    hasState: () => state !== null,
    stateText: () => R.serializeState(state!),
    load: (t) => (state = R.parseState(JSON.parse(t))),
    send: (pt, to) => {
      const r = R.encrypt(
        { state: state!, plaintext: pt, ad: ad(end, to) },
        env,
      );
      state = r.state;
      return JSON.stringify(r.message);
    },
    recv: (wire, from) => {
      const st =
        state ??
        R.acceptSession(
          {
            conversationId: CONV,
            self: device,
            message: wire,
            lookupPrekey: (id: number) => prekeys.get(id),
          },
          env,
        ).state;
      const r = R.decrypt(
        { state: st, message: wire, expectedAd: ad(from, end) },
        env,
      );
      state = r.state;
      return new Uint8Array(r.plaintext);
    },
  };
  return {
    end,
    invite: () => {
      const prekey = R.generatePrekey(
        { conversationId: CONV, prekeyId: 1 },
        env,
      );
      prekeys.set(1, prekey);
      const bundle = R.buildBundle({ device, prekey });
      const inv = R.createInvite({ conversationId: CONV, bundle, prekey });
      return { bundle: JSON.stringify(bundle), ...inv };
    },
    join: (bundle: string, commitment: string, psk: string) => {
      state = R.initiateSession(
        {
          conversationId: CONV,
          self: device,
          peerBundle: bundle,
          commitment,
          psk,
        },
        {
          ...env,
          encaps: (ek, m) => {
            const { ct, ss } = kemEncaps(ek, m);
            return { kemCt: ct, SS: ss };
          },
        },
      ).state;
    },
  };
}

type Op =
  | { k: "send"; from: 0 | 1; pt: Uint8Array }
  | { k: "deliver"; to: 0 | 1; pick: number }
  | { k: "drop"; to: 0 | 1; pick: number }
  | { k: "reload"; who: 0 | 1 };
const side = fc.constantFrom(0 as const, 1 as const);
const op: fc.Arbitrary<Op> = fc.oneof(
  {
    weight: 4,
    arbitrary: fc.record({
      k: fc.constant("send" as const),
      from: side,
      pt: fc.uint8Array({ maxLength: 300 }),
    }),
  },
  {
    weight: 4,
    arbitrary: fc.record({
      k: fc.constant("deliver" as const),
      to: side,
      pick: fc.nat(),
    }),
  },
  {
    weight: 1,
    arbitrary: fc.record({
      k: fc.constant("drop" as const),
      to: side,
      pick: fc.nat(),
    }),
  },
  {
    weight: 1,
    arbitrary: fc.record({ k: fc.constant("reload" as const), who: side }),
  },
);

/** Runs a schedule; [creator, joiner] are indices into ends. Returns the number of deliveries. */
function run(libIsCreator: boolean, ops: Op[], tag: string): number {
  const lib = libEnd(`lib-${tag}`);
  const ref = refEnd(`ref-${tag}`);
  const [creator, joiner] = libIsCreator ? [lib, ref] : [ref, lib];
  const inv = creator.invite();
  joiner.join(inv.bundle, inv.commitment, inv.psk);
  const ends = [joiner.end, creator.end] as const; // 0 = joiner (initiator), 1 = creator
  const inFlight: Array<Array<[string, Uint8Array]>> = [[], []]; // to 0, to 1
  let delivered = 0;
  for (const o of ops) {
    if (o.k === "send") {
      const from = ends[o.from];
      if (!from.hasState()) continue; // the creator speaks only after the founding message
      inFlight[1 - o.from]!.push([
        from.send(o.pt, ends[o.from === 0 ? 1 : 0]),
        o.pt,
      ]);
    } else if (o.k === "reload") {
      const e = ends[o.who];
      if (!e.hasState()) continue;
      const text = e.stateText();
      // The other implementation parses and re-serialises it byte for byte (§9.1 is one format).
      const other =
        e === lib.end
          ? R.serializeState(R.parseState(JSON.parse(text)))
          : libReader.serializeState(libReader.parseState(text));
      expect(other).toBe(text);
      e.load(text);
      expect(e.stateText()).toBe(text);
    } else {
      const q = inFlight[o.to]!;
      if (q.length === 0) continue;
      const [[wire, pt]] = q.splice(o.pick % q.length, 1) as [
        [string, Uint8Array],
      ];
      if (o.k === "drop") continue;
      const got = ends[o.to].recv(wire, ends[o.to === 0 ? 1 : 0]);
      expect(toHex(got)).toBe(toHex(pt));
      delivered++;
    }
  }
  return delivered;
}

// Node 22 (OpenSSL 3.0) has no ML-KEM; the reference needs it (SPEC-2.0 §19).
const hasNodeMlKem = (() => {
  try {
    generateKeyPairSync("ml-kem-1024" as never);
    return true;
  } catch {
    return false;
  }
})();

describe.skipIf(!hasNodeMlKem)(
  "interop: library ↔ scripts/ref (SPEC-2.0)",
  () => {
    for (const libIsCreator of [true, false]) {
      it(`random schedules, library as ${libIsCreator ? "creator (responder)" : "joiner (initiator)"}`, () => {
        let n = 0;
        let total = 0;
        fc.assert(
          fc.property(fc.array(op, { minLength: 1, maxLength: 40 }), (ops) => {
            try {
              total += run(
                libIsCreator,
                // The founding message always arrives first, so every run delivers at least once and the
                // creator has a session to answer from; later sends, drops and reorders are random.
                [
                  { k: "send", from: 0, pt: Uint8Array.of(1) },
                  { k: "deliver", to: 1, pick: 0 },
                  ...ops,
                ],
                `${libIsCreator}-${n++}`,
              );
            } catch (e) {
              if (e instanceof E2eeError)
                throw new Error(`library: ${e.code}: ${e.message}`, {
                  cause: e,
                });
              throw e;
            }
          }),
          { numRuns: Math.max(5, Math.floor(RUNS / 40)) },
        );
        expect(total).toBeGreaterThanOrEqual(n);
      });
    }
  },
);

describe.skipIf(!hasNodeMlKem)(
  "interop: a pn gap over MAX_SKIP (SPEC-2.0 §7.7 step 4)",
  () => {
    for (const libIsCreator of [true, false]) {
      it(`abandons the old chain and heals, library as ${libIsCreator ? "creator" : "joiner"}`, () => {
        const lib = libEnd(`lib-gap-${libIsCreator}`);
        const ref = refEnd(`ref-gap-${libIsCreator}`);
        const [creator, joiner] = libIsCreator ? [lib, ref] : [ref, lib];
        const inv = creator.invite();
        joiner.join(inv.bundle, inv.commitment, inv.psk);
        const [j, c] = [joiner.end, creator.end];
        const one = Uint8Array.of(1);
        for (const [from, to] of [
          [j, c],
          [c, j],
        ] as const) {
          expect(to.recv(from.send(one, to), from)).toEqual(one); // both have chains
          for (let i = 0; i < 1001; i++) from.send(one, to); // lost
          const back = to.send(Uint8Array.of(2), from);
          expect(from.recv(back, to)).toEqual(Uint8Array.of(2)); // from ratchets; pn > MAX_SKIP
          expect(to.recv(from.send(Uint8Array.of(3), to), from)).toEqual(
            Uint8Array.of(3),
          );
        }
      });
    }
  },
);
