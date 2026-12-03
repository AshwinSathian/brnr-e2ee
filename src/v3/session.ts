// encrypt and decrypt on the single v3 session (SPEC-2.0 §7.6, §7.7).
import { b64uDecode, b64uEncode, compareBytes, copyBytes } from "../codec.js";
import type { Clock, Ctx } from "../context.js";
import { fail } from "../errors.js";
import { canonicalJson } from "../jcs.js";
import { readParams } from "../parse.js";
import {
  chachaOpen,
  chachaSeal,
  x25519Dh,
  x25519PublicKey,
} from "../primitives.js";
import { LEN, LIMITS, SUITE } from "./constants.js";
import { aadOf, kdfCk, kdfRk, messageKey, pad, unpad } from "./ratchet.js";
import {
  parseStateObject,
  pushFifo,
  restampAndPrune,
  type State,
} from "./state.js";
import type {
  AssociatedData,
  DecryptResult,
  MessageV3,
  SessionState,
} from "./types.js";
import { parseMessage } from "./x3dh.js";

const raw = (s: string): Uint8Array => b64uDecode(s) as Uint8Array;
const enc = b64uEncode;
const out = (s: State): SessionState => s as unknown as SessionState;

/** JCS equality; an argument JCS refuses (cycles, non-JSON values) is never equal. */
function sameJson(a: unknown, b: unknown): boolean {
  try {
    return canonicalJson(a) === canonicalJson(b);
  } catch {
    return false;
  }
}

/** IK_A ‖ IK_B: the initiator's box key first (§7.3). */
const keysOf = (s: State): [string, string] =>
  s.role === "initiator"
    ? [s.selfBoxPk, s.peerBoxPk]
    : [s.peerBoxPk, s.selfBoxPk];

// ── encrypt (§7.6) ──────────────────────────────────────────────────────────

export function encrypt(
  ctx: Ctx,
  params: unknown,
): { state: SessionState; message: MessageV3 } {
  const now = ctx.clock();
  const p = readParams(params, ["state", "plaintext", "ad"] as const);
  const plaintext = copyBytes(p.plaintext);
  if (plaintext === null)
    return fail("E2EE_INVALID_INPUT", "plaintext must be a Uint8Array");
  // 1. A candidate fails here: it has no sending chain until its first decrypt.
  const s = parseStateObject(p.state);
  if (plaintext.length > LIMITS.MAX_PLAINTEXT_BYTES)
    fail("E2EE_PLAINTEXT_TOO_LARGE", "plaintext over 8,192 bytes");
  // 2.
  const ad: AssociatedData = {
    conversationId: s.conversationId,
    senderDeviceId: s.selfDeviceId,
    recipientDeviceId: s.peerDeviceId,
  };
  if (!sameJson(p.ad, ad))
    fail("E2EE_AD_MISMATCH", "ad does not match the state");
  // 3-4. Every persisted state has cks (§9.2).
  if (s.ns === LIMITS.MAX_INT) fail("E2EE_INVALID_STATE", "Ns exhausted");
  // 5-6.
  const [cks, mk] = kdfCk(raw(s.cks as string));
  s.cks = enc(cks);
  const header = { dh: s.dhs.pk, pn: s.pn, n: s.ns };
  s.ns += 1;
  // 7. A fresh random nonce per message (§7.4).
  const nonce = ctx.draw(LEN.nonce, "nonce");
  const handshake = s.pending ? { ...s.founding } : undefined;
  const fields = { v: 3 as const, suite: SUITE, ad, header, handshake };
  const ct = chachaSeal(
    messageKey(mk, ad, ...keysOf(s)),
    nonce,
    pad(plaintext),
    aadOf(fields),
  );
  const message: MessageV3 = {
    v: 3,
    suite: SUITE,
    header,
    nonce: enc(nonce),
    ciphertext: enc(ct),
    ad,
    ...(handshake ? { handshake } : {}),
  };
  // 8.
  return { state: out(restampAndPrune(s, now)), message };
}

// ── decrypt (§7.7) ──────────────────────────────────────────────────────────

function findSkipped(
  s: State,
  dh: string,
  n: number,
): { gi: number; ki: number } | undefined {
  const gi = s.skipped.findIndex((g) => g.dh === dh);
  const g = s.skipped[gi];
  if (g === undefined) return undefined;
  const ki = g.keys.findIndex((k) => k[0] === n);
  return ki < 0 ? undefined : { gi, ki };
}

/** Insert in dh byte order (§9.2). */
function storeSkipped(
  s: State,
  dh: string,
  n: number,
  mk: Uint8Array,
  now: Clock,
): void {
  let g = s.skipped.find((y) => y.dh === dh);
  if (g === undefined) {
    g = { dh, keys: [] };
    // Stryker disable next-line EqualityOperator: no existing group has this dh (find returned undefined above)
    const at = s.skipped.findIndex((y) => compareBytes(raw(y.dh), raw(dh)) > 0);
    s.skipped.splice(at < 0 ? s.skipped.length : at, 0, g);
  }
  g.keys.push([n, enc(mk), now.iso]);
}

/** skip(S, until) (SPEC 1.x §7.6). */
function skip(s: State, until: number, now: Clock): void {
  if (until - s.nr > LIMITS.MAX_SKIP)
    fail("E2EE_SKIP_TOO_LARGE", "skip over MAX_SKIP");
  if (s.ckr === undefined) return;
  let ck = raw(s.ckr);
  while (s.nr < until) {
    const [next, mk] = kdfCk(ck);
    storeSkipped(s, s.dhr as string, s.nr, mk, now);
    ck = next;
    s.nr += 1;
  }
  s.ckr = enc(ck);
}

export function decrypt(ctx: Ctx, params: unknown): DecryptResult {
  const now = ctx.clock();
  const p = readParams(params, ["state", "message", "expectedAd"] as const);
  // A fresh copy: the caller's state is never mutated. A candidate is accepted here only.
  const s = parseStateObject(p.state, true);
  // 1.
  const m = parseMessage(p.message);
  // 2. expectedAd is read once (by sameJson); the equal parsed m.ad is used after that.
  if (
    !sameJson(m.ad, p.expectedAd) ||
    m.ad.conversationId !== s.conversationId ||
    m.ad.senderDeviceId !== s.peerDeviceId ||
    m.ad.recipientDeviceId !== s.selfDeviceId
  )
    fail("E2EE_AD_MISMATCH", "associated data mismatch");
  // 3.
  if (m.handshake !== undefined) {
    if (s.role === "initiator")
      fail("E2EE_INVALID_INPUT", "handshake sent to an initiator");
    if (!sameJson(m.handshake, s.founding))
      fail("E2EE_SESSION_EXISTS", "a different founding handshake");
  }
  // 4. DR §3.5, restricted to one session.
  const { dh, n, pn } = m.header;
  if (dh === s.dhr && s.ckr === undefined)
    return fail("E2EE_DECRYPT_FAILED", "no receiving chain");
  const hit = findSkipped(s, dh, n);
  let mk: Uint8Array;
  if (hit) {
    mk = raw(s.skipped[hit.gi]?.keys[hit.ki]?.[1] as string);
  } else {
    if (dh === s.dhr && n < s.nr) fail("E2EE_DUPLICATE_MESSAGE", "old message");
    if (
      s.prevRemoteDh.includes(dh) ||
      (dh !== s.dhr && s.skipped.some((g) => g.dh === dh))
    )
      fail("E2EE_DUPLICATE_MESSAGE", "old ratchet key");
    if (dh !== s.dhr) {
      // A gap over MAX_SKIP on the old chain abandons its unread messages rather than failing: they are
      // lost (more than MAX_SKIP of them), and failing would leave every later chain unreadable too,
      // because each new chain's pn repeats the gap. No key of the abandoned chain is derived.
      if (pn - s.nr <= LIMITS.MAX_SKIP) skip(s, pn, now);
      if (s.dhr !== undefined)
        pushFifo(s.prevRemoteDh, s.dhr, LIMITS.MAX_PREV_REMOTE_DH);
      s.pn = s.ns;
      s.ns = 0;
      s.nr = 0;
      s.dhr = dh;
      let [rk, ck] = kdfRk(raw(s.rk), x25519Dh(raw(s.dhs.sk), raw(dh)));
      s.ckr = enc(ck);
      const dhsSk = ctx.draw(32, "dhs");
      s.dhs = { pk: enc(x25519PublicKey(dhsSk)), sk: enc(dhsSk) };
      [rk, ck] = kdfRk(rk, x25519Dh(dhsSk, raw(dh)));
      s.rk = enc(rk);
      s.cks = enc(ck);
    }
    skip(s, n, now);
    const [ckr, k] = kdfCk(raw(s.ckr as string));
    s.ckr = enc(ckr);
    s.nr += 1;
    mk = k;
  }
  // 5.
  const key = messageKey(mk, m.ad, ...keysOf(s));
  const padded = chachaOpen(key, raw(m.nonce), raw(m.ciphertext), aadOf(m));
  if (padded === null)
    return fail("E2EE_DECRYPT_FAILED", "authentication failed");
  const plaintext = unpad(padded);
  // 6. Commit. An emptied skipped group is removed by the pruning below.
  if (hit) s.skipped[hit.gi]?.keys.splice(hit.ki, 1);
  delete s.pending;
  restampAndPrune(s, now);
  return { state: out(s), plaintext, messageKey: key };
}
