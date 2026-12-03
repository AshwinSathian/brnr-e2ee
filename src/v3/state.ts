// v3 session state: strict parse, invariants and serialisation (SPEC-2.0 §9.1, §9.2).
import type { z } from "zod";
import { b64uDecode, b64uEncode, compareBytes } from "../codec.js";
import { fail } from "../errors.js";
import { canonicalJson } from "../jcs.js";
import { parseStrict } from "../parse.js";
import { x25519PublicKey } from "../primitives.js";
import { LIMITS } from "./constants.js";
import { stateSchema } from "./schemas.js";
import type { SessionState } from "./types.js";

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
