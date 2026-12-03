// v3 session state: strict parse, invariants, serialisation, upkeep and inspect (SPEC-2.0 §9).
import type { z } from "zod";
import { b64uDecode, b64uEncode, compareBytes, ms } from "../codec.js";
import type { Clock } from "../context.js";
import { fail } from "../errors.js";
import { canonicalJson } from "../jcs.js";
import { parseStrict } from "../parse.js";
import { x25519PublicKey } from "../primitives.js";
import { LIMITS } from "./constants.js";
import { stateSchema } from "./schemas.js";
import type { SessionInfo, SessionState } from "./types.js";

export type State = z.infer<typeof stateSchema>;

const raw = (s: string): Uint8Array => b64uDecode(s) as Uint8Array;
const bad = (msg: string): never => fail("E2EE_INVALID_STATE", msg);

/** A responder before its first decrypt: no chains yet (SPEC-2.0 §6.4 step 7). */
export const isCandidate = (s: State): boolean =>
  s.role === "responder" &&
  s.dhr === undefined &&
  s.cks === undefined &&
  s.ckr === undefined;

/** SPEC-2.0 §9.2. `allowCandidate`: the decrypt-only exception. */
export function checkInvariants(s: State, allowCandidate: boolean): void {
  if (s.selfBoxPk === s.peerBoxPk) bad("selfBoxPk equals peerBoxPk");
  const initiator = s.role === "initiator";
  if (s.founding.initiatorBoxPk !== (initiator ? s.selfBoxPk : s.peerBoxPk))
    bad("founding initiator key");
  if (s.pending !== undefined && !initiator) bad("pending on responder");
  if (s.pendingPrekeyDelete !== undefined && initiator)
    bad("pendingPrekeyDelete on initiator");
  if (b64uEncode(x25519PublicKey(raw(s.dhs.sk), false)) !== s.dhs.pk)
    bad("dhs key pair");
  if (initiator) {
    if (s.cks === undefined) bad("initiator without cks");
  } else if (!(allowCandidate && isCandidate(s))) {
    if (s.dhr === undefined || s.cks === undefined || s.ckr === undefined)
      bad("responder without chains");
  }
  if (s.ckr !== undefined && s.dhr === undefined) bad("ckr without dhr");
  let total = 0;
  s.skipped.forEach((g, i) => {
    const prev = s.skipped[i - 1];
    if (prev !== undefined && compareBytes(raw(prev.dh), raw(g.dh)) >= 0)
      bad("skipped order");
    if (g.keys.length === 0) bad("empty skipped group");
    g.keys.forEach((k, j) => {
      const p = g.keys[j - 1];
      if (p !== undefined && p[0] >= k[0]) bad("skipped n order");
    });
    total += g.keys.length;
  });
  if (total > LIMITS.MAX_SKIPPED_KEYS) bad("too many skipped keys");
}

/** Strict parse of a state object (SPEC 1.x §4.7) plus invariants. Returns a fresh copy. */
export function parseStateObject(x: unknown, allowCandidate = false): State {
  const s = parseStrict(stateSchema, x, "state", {
    v: 3,
    nested: (o) => [[o["founding"], 3]],
  });
  checkInvariants(s, allowCandidate);
  return s;
}

export function parseState(text: unknown): SessionState {
  if (typeof text !== "string") return bad("state is not a string");
  let x: unknown;
  try {
    x = JSON.parse(text);
  } catch {
    // Invalid JSON leaves x undefined, which fails as INVALID_STATE below.
  }
  return parseStateObject(x) as unknown as SessionState;
}

/** A candidate is refused here (SPEC-2.0 §6.4 step 7): its prekey keys must not reach storage. */
export const serializeState = (state: unknown): string =>
  canonicalJson(parseStateObject(state));

/** SPEC 1.x §9.3 step 1 for one stamp: more than FUTURE_STAMP_TOLERANCE_MS ahead → now. */
const restamp = (s: string, now: Clock): string =>
  ms(s) > now.ms + LIMITS.FUTURE_STAMP_TOLERANCE_MS ? now.iso : s;

/** SPEC-2.0 §9.3: re-stamp, then drop skipped keys past the TTL, then the oldest beyond the cap. Mutates `s`. */
export function restampAndPrune(s: State, now: Clock): State {
  s.createdAt = restamp(s.createdAt, now);
  if (s.pending) s.pending.createdAt = restamp(s.pending.createdAt, now);
  for (const g of s.skipped) for (const k of g.keys) k[2] = restamp(k[2], now);
  for (const g of s.skipped)
    g.keys = g.keys.filter(
      (k) => now.ms - ms(k[2]) <= LIMITS.SKIPPED_KEY_TTL_MS,
    );
  const all = s.skipped.flatMap((g) => g.keys.map((k) => ({ g, k })));
  // Stryker disable next-line ConditionalExpression,EqualityOperator: within the cap the drop below is empty; the check only skips the sort
  if (all.length > LIMITS.MAX_SKIPPED_KEYS) {
    all.sort(
      (a, b) =>
        ms(a.k[2]) - ms(b.k[2]) ||
        compareBytes(raw(a.g.dh), raw(b.g.dh)) ||
        a.k[0] - b.k[0],
    );
    const drop = new Set(
      all.slice(0, all.length - LIMITS.MAX_SKIPPED_KEYS).map((x) => x.k),
    );
    for (const g of s.skipped) g.keys = g.keys.filter((k) => !drop.has(k));
  }
  s.skipped = s.skipped.filter((g) => g.keys.length > 0);
  return s;
}

/** FIFO append with a cap. */
export function pushFifo<T>(a: T[], x: T, cap: number): void {
  a.push(x);
  while (a.length > cap) a.shift();
}

/** SPEC-2.0 §9.4. Stamps ahead of now read as now. */
export function inspect(stateIn: unknown, now: Clock): SessionInfo {
  const s = parseStateObject(stateIn);
  // Stryker disable next-line EqualityOperator: at equality both branches return the same stamp
  const clamp = (t: string) => (ms(t) > now.ms ? now.iso : t);
  return {
    suite: s.suite,
    role: s.role,
    conversationId: s.conversationId,
    selfDeviceId: s.selfDeviceId,
    peerDeviceId: s.peerDeviceId,
    pending: s.pending ? { createdAt: clamp(s.pending.createdAt) } : null,
    pendingPrekeyDelete: s.pendingPrekeyDelete ?? null,
    createdAt: clamp(s.createdAt),
  };
}
