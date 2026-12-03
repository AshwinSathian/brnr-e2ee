// fast-check command model of one v3 conversation (ported in spirit from 1.x test/model): two parties,
// a lossy reordering server, replays, persistence and clock jumps. Invariants:
//   I1 every successful decrypt yields a message the peer sent, and no message is delivered twice;
//   I2 every failure is a typed E2eeError, and a failed decrypt never changes the receiver's state;
//   I3 every persisted state round-trips through serializeState and parseState;
//   I4 after a heal phase (no loss), both directions deliver.
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { E2eeError } from "../../src/errors.js";
import { LIMITS } from "../../src/v3/constants.js";
import type { MessageV3, SessionState } from "../../src/v3/types.js";
import { adOf, found, party, RUNS, testClock, type Party } from "./helpers.js";

const DAY = 24 * 60 * 60 * 1000;
/** Outcome counts over all runs, so the test fails if schedules never reach the interesting paths. */
const STATS: Record<string, number> = {};
const count = (k: string) => (STATS[k] = (STATS[k] ?? 0) + 1);

interface Flight {
  id: number;
  /** World.forward when sent: a skipped key can only expire after more than the TTL of forward time. */
  forwardAtSend: number;
  to: "a" | "b";
  m: MessageV3;
}

class World {
  readonly clock = testClock();
  readonly a: Party;
  readonly b: Party;
  inflight: Flight[] = [];
  sent = new Map<number, string>();
  delivered = new Set<number>();
  /** Everything ever sent, for replays. */
  history: Flight[] = [];
  next = 0;
  /** Sum of forward clock jumps; backward jumps only make stored keys younger. */
  forward = 0;

  constructor(seed: number) {
    this.a = party(`model-a-${seed}`, this.clock);
    this.b = party(`model-b-${seed}`, this.clock);
    found(this.a, this.b);
  }

  peer = (p: "a" | "b") => (p === "a" ? this.b : this.a);
  self = (p: "a" | "b") => (p === "a" ? this.a : this.b);

  send(from: "a" | "b"): void {
    const me = this.self(from);
    if (me.state === null) return; // B can't speak before it accepts
    const id = this.next++;
    const text = `m${id}`;
    const r = me.e.encrypt({
      state: me.state,
      plaintext: new TextEncoder().encode(text),
      ad: adOf(me, this.peer(from)),
    });
    me.state = r.state;
    const f: Flight = {
      id,
      forwardAtSend: this.forward,
      to: from === "a" ? "b" : "a",
      m: r.message,
    };
    this.sent.set(id, text);
    this.inflight.push(f);
    this.history.push(f);
  }

  deliver(f: Flight): boolean {
    const to = this.self(f.to);
    const from = this.peer(f.to);
    const before = JSON.stringify(to.state);
    try {
      const state =
        to.state ??
        to.e.acceptSession({
          conversationId: f.m.ad.conversationId,
          self: to.device,
          message: f.m,
          lookupPrekey: (id) => to.prekeys.get(id),
        });
      const r = to.e.decrypt({
        state,
        message: f.m,
        expectedAd: adOf(from, to),
      });
      // I1
      expect(new TextDecoder().decode(r.plaintext)).toBe(this.sent.get(f.id));
      expect(this.delivered.has(f.id)).toBe(false);
      this.delivered.add(f.id);
      count(f.id > this.last[f.to] ? "in-order" : "out-of-order");
      this.last[f.to] = Math.max(this.last[f.to], f.id);
      // I3
      const text = to.e.serializeState(r.state);
      expect(to.e.parseState(text)).toEqual(r.state);
      to.state = r.state;
      return true;
    } catch (e) {
      // I2
      if (!(e instanceof E2eeError)) throw e;
      count(e.code);
      // A failure is a replay, or a message whose skipped key expired (§9.3); nothing else.
      const expired =
        this.forward - f.forwardAtSend > LIMITS.SKIPPED_KEY_TTL_MS;
      expect(this.delivered.has(f.id) || expired, `m${f.id}: ${e.code}`).toBe(
        true,
      );
      expect(JSON.stringify(to.state)).toBe(before);
      return false;
    }
  }

  /** Highest message id delivered to each party, to tell in-order from out-of-order. */
  private last = { a: -1, b: -1 };

  /** Persist and reload both parties (a crash between operations). */
  reload(): void {
    for (const p of [this.a, this.b])
      if (p.state !== null)
        p.state = p.e.parseState(p.e.serializeState(p.state as SessionState));
  }
}

type Cmd =
  | { k: "send"; from: "a" | "b" }
  | { k: "deliver"; pick: number }
  | { k: "drop"; pick: number }
  | { k: "replay"; pick: number }
  | { k: "reload" }
  | { k: "clock"; ms: number };

const cmd: fc.Arbitrary<Cmd> = fc.oneof(
  {
    weight: 4,
    arbitrary: fc.record({
      k: fc.constant("send" as const),
      from: fc.constantFrom("a" as const, "b" as const),
    }),
  },
  {
    weight: 4,
    arbitrary: fc.record({
      k: fc.constant("deliver" as const),
      pick: fc.nat(),
    }),
  },
  {
    weight: 1,
    arbitrary: fc.record({ k: fc.constant("drop" as const), pick: fc.nat() }),
  },
  {
    weight: 1,
    arbitrary: fc.record({ k: fc.constant("replay" as const), pick: fc.nat() }),
  },
  { weight: 1, arbitrary: fc.constant({ k: "reload" as const }) },
  {
    weight: 1,
    arbitrary: fc.record({
      k: fc.constant("clock" as const),
      ms: fc.constantFrom(1000, DAY, 31 * DAY, -2 * DAY),
    }),
  },
);

function run(seed: number, cmds: Cmd[]): void {
  const w = new World(seed);
  w.send("a");
  for (const c of cmds) {
    const n = w.inflight.length;
    switch (c.k) {
      case "send":
        w.send(c.from);
        break;
      case "deliver":
        if (n) w.deliver(w.inflight.splice(c.pick % n, 1)[0]!);
        break;
      case "drop":
        if (n) w.inflight.splice(c.pick % n, 1);
        break;
      case "replay":
        if (w.history.length) w.deliver(w.history[c.pick % w.history.length]!);
        break;
      case "reload":
        w.reload();
        break;
      case "clock":
        w.clock.advance(c.ms);
        if (c.ms > 0) w.forward += c.ms;
        break;
    }
  }
  // I4: heal. Deliver what's in flight, then a round trip each way with no loss.
  for (const f of w.inflight.splice(0)) w.deliver(f);
  if (w.b.state === null) {
    // Every founding message was lost: A (still pending) resends.
    w.send("a");
    expect(w.deliver(w.inflight.pop()!)).toBe(true);
  }
  for (const from of ["a", "b", "a"] as const) {
    w.send(from);
    expect(w.deliver(w.inflight.pop()!), `heal ${from}`).toBe(true);
  }
}

describe("conversation model", () => {
  it(`random schedules keep I1-I4 (${Math.min(RUNS, 300)} runs)`, () => {
    fc.assert(
      fc.property(fc.nat(), fc.array(cmd, { maxLength: 60 }), (seed, cmds) =>
        run(seed, cmds),
      ),
      { numRuns: Math.min(RUNS, 300) },
    );
    for (const k of ["in-order", "out-of-order", "E2EE_DUPLICATE_MESSAGE"])
      expect(STATS[k] ?? 0, k).toBeGreaterThan(0);
  });
});
