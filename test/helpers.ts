// v3 test helpers: a deterministic E2ee (SPEC-2.0 §13 tape, personalisation "e2ee/v3/test") and small utilities.
import { readFileSync } from "node:fs";
import { expect } from "vitest";
import { E2eeError, type E2eeErrorCode } from "../src/errors.js";

export const hex = (s: string): Uint8Array =>
  Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16));
export const toHex = (b: Uint8Array): string =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export const readJson = <T = unknown>(path: string): T =>
  JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8")) as T;

/** Asserts fn throws E2eeError with the code; returns the error. */
export function expectCode(fn: () => unknown, code: E2eeErrorCode): E2eeError {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(E2eeError);
    expect((e as E2eeError).code).toBe(code);
    return e as E2eeError;
  }
  throw new Error(`expected ${code}, nothing thrown`);
}

export const T0 = Date.UTC(2026, 9, 22, 12, 0, 0);

/** A test clock that can be moved. */
export function testClock(start = T0) {
  let t = start;
  return {
    now: () => new Date(t),
    set: (ms: number) => {
      t = ms;
    },
    advance: (ms: number) => {
      t += ms;
    },
    get ms() {
      return t;
    },
  };
}
import { createE2ee } from "../src/e2ee.js";
import type {
  AssociatedData,
  DeviceIdentity,
  E2ee,
  MessageV3,
  Prekey,
  SessionState,
} from "../src/types.js";
import { drbgRng, type TapeEntry } from "../src/drbg.js";
import type { Rng } from "../src/types.js";

export const RUNS = Number(process.env["FC_NUM_RUNS"] ?? 1000);

export function seedFrom(label: string): Uint8Array {
  const seed = new Uint8Array(32);
  for (let i = 0; i < label.length; i++)
    seed[i % 32] = (seed[i % 32]! + label.charCodeAt(i)) & 255;
  return seed;
}

/** Deterministic v3 E2ee seeded from a label, with a movable clock. */
export function makeE2ee(
  label = "default",
  clock = testClock(),
): {
  e: E2ee;
  tape: TapeEntry[];
  clock: ReturnType<typeof testClock>;
  rng: Rng;
} {
  const { rng, tape } = drbgRng(seedFrom(label), "e2ee/v3/test");
  return {
    e: createE2ee({ rng, now: clock.now, dangerouslyAllowTestRng: true }),
    tape,
    clock,
    rng,
  };
}

/** An E2ee whose draws come from `draw` (purpose, length) after the health check. */
export function scriptedE2ee(
  draw: (n: number, purpose: string) => Uint8Array,
  now = testClock().now,
): E2ee {
  let health = 0;
  const rng = ((n: number, purpose?: string) => {
    if (purpose === "health") return new Uint8Array(n).fill(++health);
    return draw(n, purpose ?? "");
  }) as Rng;
  return createE2ee({ rng, now });
}

/** Purposes and lengths of the draws after the health check. */
export const draws = (tape: readonly TapeEntry[]) =>
  tape
    .filter((t) => t.purpose !== "health")
    .map((t) => `${t.purpose}/${t.bytes.length}`);

// ── Two-party fixture (SPEC-2.0 §6, §7) ──────────────────────────────────────

export const CONV = "conv-1";

export interface Party {
  name: string;
  e: E2ee;
  tape: TapeEntry[];
  device: DeviceIdentity;
  prekeys: Map<number, Prekey>;
  state: SessionState | null;
}

export function party(name: string, clock = testClock()): Party {
  const { e, tape } = makeE2ee(name, clock);
  return {
    name,
    e,
    tape,
    device: e.generateIdentity(name),
    prekeys: new Map(),
    state: null,
  };
}

/** AD for a message from `from` to `to`. */
export const adOf = (from: Party, to: Party, conv = CONV): AssociatedData => ({
  conversationId: conv,
  senderDeviceId: from.device.deviceId,
  recipientDeviceId: to.device.deviceId,
});

/** B publishes a bundle and invite; A founds the session. */
export function found(a: Party, b: Party, prekeyId = 1, conv = CONV): void {
  const prekey = b.e.generatePrekey({
    conversationId: conv,
    prekeyId: prekeyId,
  });
  b.prekeys.set(prekeyId, prekey);
  const bundle = b.e.buildBundle({ device: b.device, prekey });
  const inv = b.e.createInvite({ conversationId: conv, bundle, prekey });
  a.state = a.e.initiateSession({
    conversationId: conv,
    self: a.device,
    peerBundle: bundle,
    commitment: inv.commitment,
    psk: inv.psk,
  });
}

export function send(
  from: Party,
  to: Party,
  text: string,
  conv = CONV,
): MessageV3 {
  const r = from.e.encrypt({
    state: from.state as SessionState,
    plaintext: new TextEncoder().encode(text),
    ad: adOf(from, to, conv),
  });
  from.state = r.state;
  return r.message;
}

/** The receive flow without the store: accept a founding message when there is no state yet. */
export function receive(to: Party, from: Party, m: MessageV3): string {
  const state =
    to.state ??
    to.e.acceptSession({
      conversationId: m.ad.conversationId,
      self: to.device,
      message: m,
      lookupPrekey: (id) => to.prekeys.get(id),
    });
  const r = to.e.decrypt({ state, message: m, expectedAd: adOf(from, to) });
  to.state = r.state;
  return new TextDecoder().decode(r.plaintext);
}

/** A founded and confirmed pair: A → B, then B → A. */
export function pair(label: string, clock = testClock()) {
  const a = party(`${label}-a`, clock);
  const b = party(`${label}-b`, clock);
  found(a, b);
  receive(b, a, send(a, b, "hello"));
  receive(a, b, send(b, a, "hi"));
  return { a, b };
}
