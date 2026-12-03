// Recomputes every vectors/v3 file with the independent reference (scripts/ref/ref-v3.mjs).
//   node scripts/ref/check-v3.mjs
// One line per file; exit 1 on any failure or on a vector file this script does not handle.
import { readFileSync, readdirSync } from "node:fs";
import * as R from "./ref-v3.mjs";

const { b64u, unb64u, enc, hex, jcsText, E2eeError } = R;
const DIR = new URL("../../vectors/v3/", import.meta.url);
const read = (f) => JSON.parse(readFileSync(new URL(f, DIR), "utf8"));

let checks = 0;
let cases = 0;
function eq(a, b, what) {
  checks++;
  const s = (x) => (typeof x === "string" ? x : JSON.stringify(x));
  if (s(a) !== s(b))
    throw new Error(
      `${what}\n    ref:    ${s(a).slice(0, 160)}\n    vector: ${s(b).slice(0, 160)}`,
    );
}
/** Runs fn and returns the E2eeError code, or null. Any other error propagates. */
function codeOf(fn) {
  try {
    fn();
    return null;
  } catch (e) {
    if (e instanceof E2eeError) return e.code;
    throw e;
  }
}
const noRng = () => {
  throw new Error("unexpected rng draw");
};
const seedOf = (name) => hex(Buffer.concat([enc(`vector-v3/${name}`)], 32));
const at = (iso) => () => new Date(R.tsMs(iso));

/** A party: health check and identity from its tape (SPEC-2.0 §13). */
class Party {
  constructor(p) {
    this.name = p.name;
    eq(p.seed, seedOf(p.name), `${p.name}: seed`);
    this.tapeLen = p.tape.length;
    this.draw = R.tape(p.seed, p.tape);
    R.healthCheck(this.draw);
    this.identity = R.generateIdentity(p.identity.deviceId, {
      rng: this.draw,
    });
    eq(jcsText(this.identity), jcsText(p.identity), `${p.name}: identity`);
  }
  done() {
    eq(this.draw.at(), this.tapeLen, `${this.name}: tape fully consumed`);
  }
}

/**
 * The `encaps` callback (SPEC-2.0 §19 "Open"): node:crypto cannot encapsulate with a given m, so kemCt
 * is taken from the vector and checked: Decaps(dk, kemCt) must equal G(m ‖ H(ek))[0..32], which is
 * computed with SHA3 and not node's KEM. Equality means kemCt = Encaps_internal(ek, m) (decapsulation
 * re-encrypts and would otherwise return J(z ‖ c)).
 */
const encapsFrom = (kemCtB64, prekey) => (ek, m) => {
  const kemCt = unb64u(kemCtB64);
  const { ek: ek2, dk } = R.kemKeyGen(unb64u(prekey.kemSeed));
  eq(hex(ek2), hex(ek), "encaps: kemEk is the creator's KeyGen(kemSeed)");
  const SS = R.kemKeyFromM(ek, m);
  eq(
    hex(R.kemDecaps(dk, kemCt)),
    hex(SS),
    "encaps: Decaps(kemCt) = G(m‖H(ek))",
  );
  return { kemCt, SS };
};
const firstHandshake = (events, by) =>
  JSON.parse(
    events.find(
      (e) => e.type === "send" && e.by === by && e.message.includes("kemCt"),
    ).message,
  ).handshake;
const adOf = (conversationId, from, to) => ({
  conversationId,
  senderDeviceId: from.identity.deviceId,
  recipientDeviceId: to.identity.deviceId,
});

const SNAP = [
  "rk",
  "dhs",
  "dhr",
  "cks",
  "ckr",
  "ns",
  "nr",
  "pn",
  "prevRemoteDh",
  "skipped",
  "pending",
  "pendingPrekeyDelete",
];
function snap(mine, exp, where) {
  for (const k of Object.keys(exp))
    if (!SNAP.includes(k))
      throw new Error(`${where}: unknown snapshot key ${k}`);
  for (const k of SNAP)
    eq(
      k in mine ? jcsText(mine[k]) : "absent",
      k in exp ? jcsText(exp[k]) : "absent",
      `${where}: state.${k}`,
    );
}
const hexAll = (o) =>
  Object.fromEntries(
    Object.entries(o).map(([k, v]) => [
      k,
      v instanceof Uint8Array ? hex(v) : v,
    ]),
  );

/** Replays a scripted conversation (field guide "Scripted conversations"). */
function replay(v) {
  const P = new Map(v.parties.map((p) => [p.name, new Party(p)]));
  const conv = v.conversationId;
  let nowMs = R.tsMs(v.startTime);
  const now = () => new Date(nowMs);
  const states = new Map();
  const msgs = [];
  const out = { P, states, msgs, plaintexts: [], messageKeys: [] };
  let prekey = null;
  let prekeyLive = false;
  for (const [i, ev] of v.events.entries()) {
    const where = `event ${i} (${ev.type} ${ev.by ?? ""} #${ev.index ?? ""})`;
    cases++;
    if (ev.type === "advance") {
      nowMs += ev.ms;
    } else if (ev.type === "found") {
      const C = P.get(ev.creator);
      const J = P.get(ev.joiner);
      prekey = R.generatePrekey(
        { conversationId: conv, prekeyId: 1 },
        { rng: C.draw, now },
      );
      eq(jcsText(prekey), jcsText(ev.prekey), `${where}: prekey`);
      const bundle = R.buildBundle({ device: C.identity, prekey });
      eq(jcsText(bundle), jcsText(ev.bundle), `${where}: bundle`);
      const invite = R.createInvite({ conversationId: conv, bundle, prekey });
      eq(jcsText(invite), jcsText(ev.invite), `${where}: invite`);
      const r = R.initiateSession(
        {
          conversationId: conv,
          self: J.identity,
          peerBundle: bundle,
          commitment: invite.commitment,
          psk: invite.psk,
        },
        {
          rng: J.draw,
          now,
          encaps: encapsFrom(firstHandshake(v.events, J.name).kemCt, prekey),
        },
      );
      snap(r.state, ev.state, where);
      states.set(J.name, r.state);
      Object.assign(out, { initiate: r.trace, prekey, bundle, invite });
      prekeyLive = true;
    } else if (ev.type === "send") {
      const by = P.get(ev.by);
      const r = R.encrypt(
        {
          state: states.get(ev.by),
          plaintext: enc(ev.plaintext),
          ad: adOf(conv, by, P.get(ev.to)),
        },
        { rng: by.draw, now },
      );
      eq(hex(r.trace.mk), ev.mk, `${where}: mk`);
      eq(hex(r.trace.adHash), ev.adHash, `${where}: adHash`);
      eq(b64u(r.trace.messageKey), ev.messageKey, `${where}: messageKey`);
      eq(jcsText(r.message), ev.message, `${where}: message`);
      snap(r.state, ev.state, where);
      states.set(ev.by, r.state);
      msgs[ev.index] = r.message;
    } else if (ev.type === "recv") {
      const by = P.get(ev.by);
      let m = msgs[ev.index];
      if (ev.tamper) {
        eq(
          ev.message !== jcsText(m),
          true,
          `${where}: tampered message differs`,
        );
        m = ev.message;
      }
      let S = states.get(ev.by);
      let accepted = false;
      let r;
      const err = codeOf(() => {
        if (!S) {
          const a = R.acceptSession(
            {
              conversationId: conv,
              self: by.identity,
              message: m,
              lookupPrekey: (id) =>
                prekeyLive && id === prekey.prekeyId ? prekey : undefined,
            },
            { now },
          );
          S = a.state;
          accepted = true;
          out.accept = a.trace;
          out.candidate = a.state;
        }
        r = R.decrypt(
          { state: S, message: m, expectedAd: adOf(conv, P.get(ev.from), by) },
          { rng: by.draw, now },
        );
      });
      eq(err, ev.error ?? null, `${where}: error code`);
      if (err) continue;
      eq(accepted, ev.accepted === true, `${where}: accepted`);
      eq(r.plaintext.toString("utf8"), ev.plaintext, `${where}: plaintext`);
      eq(r.messageKey, ev.messageKey, `${where}: messageKey`);
      eq(!!r.trace.ratchet, !!ev.ratchet, `${where}: ran a DH ratchet`);
      if (ev.ratchet)
        eq(
          jcsText(hexAll(r.trace.ratchet)),
          jcsText(ev.ratchet),
          `${where}: ratchet`,
        );
      if (ev.tamper) {
        eq(ev.state, undefined, `${where}: tampered recv has no state`);
        continue;
      }
      snap(r.state, ev.state, where);
      states.set(ev.by, r.state);
      out.plaintexts[ev.index] = r.plaintext.toString("utf8");
      out.messageKeys[ev.index] = r.messageKey;
      if (accepted) prekeyLive = false; // withSession flush (§10)
    } else throw new Error(`${where}: unknown event type`);
  }
  for (const p of P.values()) p.done();
  return out;
}

/** The plaintext of the next message `state` sends, read by opening `message` with the sender's own key. */
function ownPlaintext(state, message) {
  const m = JSON.parse(message);
  const [, mk] = R.kdfCk(unb64u(state.cks));
  const iks = [unb64u(state.selfBoxPk), unb64u(state.peerBoxPk)];
  const key = R.mkPrime(mk, R.adHash(m.ad, ...iks));
  const padded = R.open(key, unb64u(m.nonce), unb64u(m.ciphertext), R.aadOf(m));
  if (!padded) throw new Error("sender's own key does not open its message");
  return R.unpad(padded);
}

// ── Per-file checks ──────────────────────────────────────────────────────────
/** The x3dh-v3 conversation, replayed again for the files that build on it. */
const x3dh = () => replay(read("x3dh-v3.json"));

const FILES = {
  "jcs.json"(v) {
    for (const c of v.cases) {
      cases++;
      eq(jcsText(c.input), c.output, `jcs ${c.output.slice(0, 30)}`);
    }
    cases++;
    const [a, b] = [unb64u(v.rawOrder.a), unb64u(v.rawOrder.b)];
    eq(
      Buffer.compare(a, b) < 0 ? "a < b" : "b < a",
      v.rawOrder.rawBytesOrder,
      "raw order",
    );
    eq(
      v.rawOrder.a < v.rawOrder.b ? "a < b" : "b < a",
      v.rawOrder.textOrder,
      "text order",
    );
  },

  "padding.json"(v) {
    eq(jcsText(v.buckets), jcsText(R.BUCKETS), "buckets");
    for (const c of v.valid) {
      cases++;
      const p = Buffer.from(c.plaintext, "hex");
      eq(p.length, c.plaintextLength, `length ${c.plaintextLength}`);
      eq(hex(R.pad(p)), c.padded, `pad ${c.plaintextLength}`);
      eq(
        hex(R.unpad(Buffer.from(c.padded, "hex"))),
        c.plaintext,
        `unpad ${c.plaintextLength}`,
      );
    }
    cases++;
    eq(
      codeOf(() => R.pad(Buffer.alloc(v.tooLarge.plaintextLength))),
      v.tooLarge.error,
      "too large",
    );
    for (const c of v.invalid) {
      cases++;
      eq(
        codeOf(() => R.unpad(Buffer.from(c.padded, "hex"))),
        c.error,
        `unpad: ${c.why}`,
      );
    }
  },

  "fingerprint.json"(v) {
    cases++;
    eq(v.iterations, R.FINGERPRINT_ITERATIONS, "iterations");
    const l = v.libsignal;
    const fa = R.fingerprintChain(
      Buffer.from(l.aliceIdentity, "hex"),
      l.aliceStableId,
    ).subarray(0, 32);
    const fb = R.fingerprintChain(
      Buffer.from(l.bobIdentity, "hex"),
      l.bobStableId,
    ).subarray(0, 32);
    eq(hex(fa), l.aliceFp32, "alice fp32");
    eq(hex(fb), l.bobFp32, "bob fp32");
    const [x, y] = [R.digits30(fa), R.digits30(fb)];
    eq(x < y ? x + y : y + x, l.displayable, "displayable");
  },

  "bundle-v3.json"(v) {
    cases++;
    eq(v.suite, R.SUITE, "suite");
    const p = new Party(v.party);
    const prekey = R.generatePrekey(
      // Parameters; bundle-v3 has no other source for them.
      { conversationId: v.prekey.conversationId, prekeyId: v.prekey.prekeyId },
      {
        rng: p.draw,
        now: at(v.time),
      },
    );
    eq(jcsText(prekey), jcsText(v.prekey), "prekey");
    const bundle = R.buildBundle({ device: p.identity, prekey });
    eq(jcsText(bundle), jcsText(v.bundle), "bundle");
    eq(hex(R.sha256(unb64u(bundle.kemEk))), v.kemEkSha256, "kemEkSha256");
    // ek ends with ρ = G(d ‖ 4): a check of node's keygen that does not use node's KEM.
    eq(
      hex(unb64u(bundle.kemEk).subarray(1536)),
      hex(R.kemRho(unb64u(prekey.kemSeed).subarray(0, 32))),
      "kemEk ρ",
    );
    eq(
      jcsText(R.parseBundle(bundle)),
      jcsText(bundle),
      "parseBundle accepts it",
    );
    p.done();
  },

  "invite-v3.json"(v) {
    cases++;
    const pre = R.commitmentPreimage(v.conversationId, v.bundle);
    eq(hex(pre), v.commitmentPreimage, "commitmentPreimage");
    const prekey = read("bundle-v3.json").prekey; // the prekey this bundle was built from
    eq(v.prekeyPsk, prekey.psk, "prekeyPsk is bundle-v3's prekey psk");
    const inv = R.createInvite({
      conversationId: v.conversationId,
      bundle: v.bundle,
      prekey,
    });
    eq(inv.commitment, b64u(R.sha256(pre)), "commitment = SHA-256(preimage)");
    eq(jcsText(inv), jcsText(v.invite), "invite");
    for (const c of v.verifyBundle) {
      cases++;
      eq(R.verifyBundle(c), c.result, `verifyBundle: ${c.name}`);
    }
  },

  "x3dh-v3.json"(v) {
    const r = x3dh();
    const h = v.handshake;
    const t = hexAll(r.initiate);
    for (const k of [
      "ek",
      "ekPk",
      "encapsM",
      "dhs",
      "dhsPk",
      "DH1",
      "DH2",
      "DH3",
      "kemCt",
      "SS",
      "ikm",
      "info",
      "SK",
      "tagKey",
      "pskTagInput",
      "pskTag",
    ])
      eq(t[k], h[k], `handshake.${k}`);
    eq(
      jcsText(r.states.get("alice").founding),
      jcsText(h.founding),
      "founding",
    );
    eq(
      hex(unb64u(r.states.get("alice").responderPrekeyDigest)),
      h.responderPrekeyDigest,
      "responderPrekeyDigest (initiator)",
    );
    eq(
      jcsText(hexAll(r.initiate.initiatorRatchet)),
      jcsText(h.initiatorRatchet),
      "initiatorRatchet",
    );
    // Responder side: same SS through decapsulation, same SK, same digest.
    eq(hex(r.accept.SS), h.SS, "responder SS = Decaps(dk, kemCt)");
    eq(hex(r.accept.SK), h.SK, "responder SK");
    eq(
      r.candidate.responderPrekeyDigest,
      r.states.get("alice").responderPrekeyDigest,
      "responderPrekeyDigest (responder)",
    );
    eq(
      hex(unb64u(r.candidate.rk)),
      h.responderCandidate.rk,
      "responderCandidate.rk",
    );
    eq(
      jcsText(r.candidate.dhs),
      jcsText(h.responderCandidate.dhs),
      "responderCandidate.dhs",
    );
    eq(
      codeOf(() => R.serializeState(r.candidate)),
      "E2EE_INVALID_STATE",
      "candidate cannot be serialised",
    );
  },

  "ratchet-linear-v3.json": (v, f) => replay(v, f),
  "ratchet-interleaved-v3.json": (v, f) => replay(v, f),
  "handshake-resend-v3.json": (v, f) => replay(v, f),
  "aead-ad-v3.json": (v, f) => replay(v, f),
  "ratchet-skip-v3.json"(v, f) {
    eq(
      JSON.stringify(v.limits),
      JSON.stringify({
        MAX_SKIP: R.MAX_SKIP,
        MAX_SKIPPED_KEYS: R.MAX_SKIPPED_KEYS,
        SKIPPED_KEY_TTL_MS: R.SKIPPED_KEY_TTL_MS,
      }),
      "limits",
    );
    replay(v, f);
  },

  "report-v3.json"(v, f) {
    const r = replay(v, f);
    cases++;
    eq(v.disclosure.v, 3, "disclosure v");
    const it = v.disclosure.items[0];
    eq(v.disclosure.items.length, 1, "one item");
    eq(jcsText(it.message), jcsText(r.msgs[0]), "item.message");
    eq(it.messageKey, r.messageKeys[0], "item.messageKey");
    eq(it.plaintext, r.plaintexts[0], "item.plaintext");
    for (const c of v.verify) {
      cases++;
      eq(R.verifyReportDisclosureItem(c.item), c.result, `verify: ${c.name}`);
    }
  },

  "safety-number-v2.json"(v) {
    cases++;
    eq(v.version, R.SAFETY_NUMBER_VERSION, "version");
    eq(v.iterations, R.FINGERPRINT_ITERATIONS, "iterations");
    const { initiator: I, responder: S } = v;
    // The founding is an input; it must be the one the x3dh-v3 replay produced (checked below).
    const fd = R.foundingDigest(I.founding);
    eq(hex(fd), I.foundingDigest, "initiator foundingDigest");
    const bound = { initiator: fd, responder: unb64u(S.responderPrekeyDigest) };
    const side = (role, x) => {
      const d = R.idDigest(role, x.deviceId, unb64u(x.boxPk), bound[role]);
      eq(hex(d), x.idDigest, `${role} idDigest`);
      const fp = R.fingerprintChain(d, x.deviceId).subarray(0, 32);
      eq(hex(fp), x.fp32, `${role} fp32`);
      eq(R.digits30(fp), x.digits30, `${role} digits30`);
    };
    side("initiator", I);
    side("responder", S);
    // The same numbers from the x3dh-v3 session states, on both sides.
    const r = x3dh();
    const alice = r.states.get("alice");
    const bob = r.states.get("bob");
    eq(jcsText(alice.founding), jcsText(I.founding), "founding from x3dh-v3");
    eq(
      jcsText(bob.founding),
      jcsText(I.founding),
      "bob holds the same founding",
    );
    eq(
      alice.responderPrekeyDigest,
      S.responderPrekeyDigest,
      "responderPrekeyDigest from x3dh-v3",
    );
    for (const [st, x] of [
      [alice, I],
      [bob, S],
    ]) {
      eq(st.selfDeviceId, x.deviceId, "deviceId");
      eq(st.selfBoxPk, x.boxPk, "boxPk");
    }
    const sa = R.safetyNumber(alice);
    const sb = R.safetyNumber(bob);
    eq(sa.digits, v.digits, "digits (initiator)");
    eq(sb.digits, v.digits, "digits (responder)");
    eq(jcsText(sa.groups), jcsText(v.groups), "groups");
    eq(hex(sa.qrPayload), v.qrPayloadInitiator, "qrPayloadInitiator");
    eq(hex(sb.qrPayload), v.qrPayloadResponder, "qrPayloadResponder");
    const v1 = Buffer.from(sb.qrPayload);
    v1.writeUInt16BE(1);
    const scans = {
      "each side scans the other": () =>
        R.verifySafetyNumberPayload(sa, sb.qrPayload) &&
        R.verifySafetyNumberPayload(sb, sa.qrPayload),
      "a side scans itself": () =>
        R.verifySafetyNumberPayload(sa, sa.qrPayload),
      "version 1 payload": () => R.verifySafetyNumberPayload(sa, v1),
    };
    for (const c of v.verify) {
      cases++;
      if (!scans[c.name]) throw new Error(`unknown verify case ${c.name}`);
      eq(scans[c.name](), c.result, `verify: ${c.name}`);
    }
  },

  "state-schema-v3.json"(v) {
    for (const c of v.cases) {
      cases++;
      eq(
        codeOf(() => R.parseState(c.serialized)) ?? "ok",
        c.result,
        `parseState: ${c.name}`,
      );
      if (c.result === "ok")
        eq(
          R.serializeState(c.serialized),
          c.serialized,
          `serializeState round trip: ${c.name}`,
        );
    }
  },

  "wire-size-v3.json"(v) {
    cases++;
    const party = (name, entries, deviceId) => {
      const draw = R.tape(seedOf(name), entries);
      R.healthCheck(draw);
      return {
        draw,
        n: entries.length,
        identity: R.generateIdentity(deviceId, { rng: draw }),
      };
    };
    const a = party("wire-a", v.tapes.a, "a".repeat(128));
    const b = party("wire-b", v.tapes.b, "b".repeat(128));
    const conv = "c".repeat(128);
    const now = at("2026-12-01T12:00:00.000Z");
    const prekey = R.generatePrekey(
      { conversationId: conv, prekeyId: R.MAX_INT },
      { rng: b.draw, now },
    );
    const bundle = R.buildBundle({ device: b.identity, prekey });
    const invite = R.createInvite({ conversationId: conv, bundle, prekey });
    const m0 = JSON.parse(v.message);
    const { state } = R.initiateSession(
      { conversationId: conv, self: a.identity, peerBundle: bundle, ...invite },
      { rng: a.draw, now, encaps: encapsFrom(m0.handshake.kemCt, prekey) },
    );
    const S = { ...state, ns: R.MAX_INT - 1, pn: R.MAX_INT };
    const { message } = R.encrypt(
      { state: S, plaintext: Buffer.alloc(8192, 0x41), ad: adOf(conv, a, b) },
      { rng: a.draw, now },
    );
    eq(jcsText(message), v.message, "message");
    eq(enc(jcsText(message)).length, v.bytes, "bytes");
    eq(v.maxWireBytes, R.MAX_WIRE_BYTES, "maxWireBytes");
    eq(v.bytes <= R.MAX_WIRE_BYTES, true, "within MAX_WIRE_BYTES");
    eq(
      jcsText(R.parseMessage(v.message)),
      v.message,
      "parseMessage accepts it",
    );
    eq(a.draw.at(), a.n, "wire-a tape consumed");
    eq(b.draw.at(), b.n, "wire-b tape consumed");
  },

  "negative-v3.json"(v) {
    const conv = v.conversationId;
    const now = at(v.startTime);
    const ref = x3dh();
    const NEG = {
      "wrong psk"(c) {
        const I = new Party(c.initiator);
        const B = new Party(c.responder);
        const prekey = R.generatePrekey(
          { conversationId: conv, prekeyId: 1 },
          { rng: B.draw, now },
        );
        eq(jcsText(prekey), jcsText(c.prekey), "prekey");
        eq(
          c.initiatorPsk !== prekey.psk,
          true,
          "initiatorPsk is not the prekey's",
        );
        const bundle = R.buildBundle({ device: B.identity, prekey });
        const { commitment } = R.createInvite({
          conversationId: conv,
          bundle,
          prekey,
        });
        const m = JSON.parse(c.message);
        const { state } = R.initiateSession(
          {
            conversationId: conv,
            self: I.identity,
            peerBundle: bundle,
            commitment,
            psk: c.initiatorPsk,
          },
          { rng: I.draw, now, encaps: encapsFrom(m.handshake.kemCt, prekey) },
        );
        const sent = R.encrypt(
          {
            state,
            plaintext: ownPlaintext(state, c.message),
            ad: adOf(conv, I, B),
          },
          { rng: I.draw, now },
        );
        eq(jcsText(sent.message), c.message, "message");
        R.kemOps.keygen = R.kemOps.decaps = 0;
        const err = codeOf(() =>
          R.acceptSession(
            {
              conversationId: conv,
              self: B.identity,
              message: c.message,
              lookupPrekey: () => prekey,
            },
            { now },
          ),
        );
        eq(err, c.error, "acceptSession error");
        eq(
          R.kemOps.keygen + R.kemOps.decaps,
          c.kemOps,
          "ML-KEM operations before the pskTag check",
        );
        I.done();
        B.done();
      },
      "bundle fails the commitment"(c) {
        eq(
          R.verifyBundle({
            conversationId: c.conversationId,
            bundle: c.peerBundle,
            commitment: c.commitment,
          }),
          false,
          "verifyBundle",
        );
        eq(
          c.commitment,
          ref.invite.commitment,
          "commitment is the genuine invite's",
        );
        const { self, peerBundle, commitment, psk } = c;
        eq(
          codeOf(() =>
            R.initiateSession(
              {
                conversationId: c.conversationId,
                self,
                peerBundle,
                commitment,
                psk,
              },
              { rng: noRng, now, encaps: noRng },
            ),
          ),
          c.error,
          "initiateSession error",
        );
      },
      "kemCt bit flipped (pskTag valid)"(c) {
        const B = new Party(c.responder);
        const prekey = R.generatePrekey(
          { conversationId: conv, prekeyId: 1 },
          { rng: B.draw, now },
        );
        eq(jcsText(prekey), jcsText(c.prekey), "prekey");
        const orig = ref.msgs[0];
        const m = JSON.parse(c.message);
        const ct = unb64u(orig.handshake.kemCt);
        ct[c.flippedByte] ^= 0x01;
        eq(
          m.handshake.kemCt,
          b64u(ct),
          "kemCt is the founding kemCt with one bit flipped",
        );
        eq(
          m.handshake.pskTag,
          b64u(R.pskTag(unb64u(prekey.psk), conv, m.handshake)),
          "pskTag recomputed under the true psk",
        );
        // The message is re-encrypted (its own plaintext), so only the ciphertext differs besides the two fields.
        const rest = (x) =>
          jcsText({
            ...x,
            ciphertext: "",
            handshake: { ...x.handshake, kemCt: "", pskTag: "" },
          });
        eq(rest(m), rest(orig), "otherwise the x3dh-v3 founding message");
        let a;
        const err = codeOf(() => {
          a = R.acceptSession(
            {
              conversationId: conv,
              self: B.identity,
              message: c.message,
              lookupPrekey: () => prekey,
            },
            { now },
          );
        });
        eq(err ?? "ok", c.acceptResult, "acceptSession");
        eq(hex(a.trace.SS), c.ssRejected, "ssRejected = Decaps(dk, kemCt')");
        eq(
          hex(R.kemRejectKey(unb64u(prekey.kemSeed).subarray(32), ct)),
          c.ssRejected,
          "ssRejected = J(z ‖ kemCt')",
        );
        const exp = {
          conversationId: conv,
          senderDeviceId: m.ad.senderDeviceId,
          recipientDeviceId: B.identity.deviceId,
        };
        eq(
          codeOf(() =>
            R.decrypt(
              { state: a.state, message: c.message, expectedAd: exp },
              { rng: B.draw, now },
            ),
          ),
          c.error,
          "decrypt error",
        );
        B.done();
      },
      "kemEk with an unreduced coefficient"(c) {
        const ek = unb64u(c.bundle.kemEk);
        eq([ek[0], ek[1] & 0x0f], [0xff, 0x0f], "first coefficient is 4095");
        eq(
          codeOf(() => R.parseBundle(c.bundle)),
          c.error,
          "parseBundle error",
        );
      },
      "handshake sent to an initiator"(c) {
        const st = R.parseState(c.state);
        eq(st.role, "initiator", "state is an initiator");
        eq(
          jcsText(JSON.parse(c.message).handshake),
          jcsText(st.founding),
          "handshake is the initiator's own founding",
        );
        eq(
          codeOf(() =>
            R.decrypt(
              { state: c.state, message: c.message, expectedAd: c.expectedAd },
              { rng: noRng, now },
            ),
          ),
          c.error,
          "decrypt error",
        );
      },
      "prekey of another conversation"(c) {
        const M = new Party(c.initiator);
        const B = new Party(c.responder);
        const other = c.prekey.conversationId;
        eq(
          other !== c.conversationId,
          true,
          "the prekey belongs to another conversation",
        );
        // bob's tape draws his conv-v3 prekey 1 (x3dh-v3's); prekey 2 of `other` comes from prekeyParty's tape.
        const own = R.generatePrekey(
          { conversationId: c.conversationId, prekeyId: 1 },
          { rng: B.draw, now },
        );
        eq(
          jcsText(own),
          jcsText(ref.prekey),
          "bob's tape gives his conv-v3 prekey 1",
        );
        const PP = new Party(c.prekeyParty);
        const prekey = R.generatePrekey(
          { conversationId: other, prekeyId: c.prekey.prekeyId },
          { rng: PP.draw, now },
        );
        eq(
          jcsText(prekey),
          jcsText(c.prekey),
          "prekey 2 from prekeyParty's tape",
        );
        PP.done();
        const bundle = R.buildBundle({ device: B.identity, prekey });
        eq(jcsText(bundle), jcsText(c.bundle), "bundle");
        const invite = R.createInvite({
          conversationId: other,
          bundle,
          prekey,
        });
        eq(
          jcsText(invite),
          jcsText(c.invite),
          "the other conversation's invite",
        );
        eq(
          codeOf(() =>
            R.createInvite({
              conversationId: c.conversationId,
              bundle,
              prekey,
            }),
          ),
          "E2EE_INVALID_INPUT",
          "createInvite refuses the prekey for this conversation (§5.3)",
        );
        // The attacker's commitment for this conversation: a hash of public data (§5.1).
        const commitment = b64u(
          R.sha256(R.commitmentPreimage(c.conversationId, bundle)),
        );
        eq(commitment, c.commitment, "commitment over this conversationId");
        const m = JSON.parse(c.message);
        const { state } = R.initiateSession(
          {
            conversationId: c.conversationId,
            self: M.identity,
            peerBundle: bundle,
            commitment,
            psk: invite.psk,
          },
          { rng: M.draw, now, encaps: encapsFrom(m.handshake.kemCt, prekey) },
        );
        const sent = R.encrypt(
          {
            state,
            plaintext: ownPlaintext(state, c.message),
            ad: adOf(c.conversationId, M, B),
          },
          { rng: M.draw, now },
        );
        eq(jcsText(sent.message), c.message, "message");
        // Without the §6.4 step 4 check the forgery would get past pskTag; the check is what rejects it.
        eq(
          m.handshake.pskTag,
          b64u(R.pskTag(unb64u(prekey.psk), c.conversationId, m.handshake)),
          "pskTag valid under the leaked psk",
        );
        R.kemOps.keygen = R.kemOps.decaps = 0;
        const err = codeOf(() =>
          R.acceptSession(
            {
              conversationId: c.conversationId,
              self: B.identity,
              message: c.message,
              lookupPrekey: () => prekey,
            },
            { now },
          ),
        );
        eq(err, c.error, "acceptSession error");
        eq(
          R.kemOps.keygen + R.kemOps.decaps,
          c.kemOps,
          "ML-KEM operations before the conversation check",
        );
        M.done();
        // bob's tape continues with dhs, dhs, nonce, which no call in this case makes (reported).
        eq(B.draw.at(), 6, "bob's draws through generatePrekey");
      },
      "second founding handshake to a responder"(c) {
        // alice-again draws from its own tape, but founds with alice's identity (field guide: "same
        // identity as alice"); the identity its tape generates goes unused.
        const A2 = new Party(c.secondInitiator);
        const alice = ref.P.get("alice");
        const { prekey, bundle, invite } = ref;
        const m = JSON.parse(c.message);
        eq(
          m.handshake.initiatorBoxPk,
          alice.identity.boxPk,
          "founded with alice's box key",
        );
        const { state } = R.initiateSession(
          {
            conversationId: conv,
            self: alice.identity,
            peerBundle: bundle,
            ...invite,
          },
          { rng: A2.draw, now, encaps: encapsFrom(m.handshake.kemCt, prekey) },
        );
        const bob = { identity: { deviceId: bundle.deviceId } };
        const sent = R.encrypt(
          {
            state,
            plaintext: ownPlaintext(state, c.message),
            ad: adOf(conv, alice, bob),
          },
          { rng: A2.draw, now },
        );
        eq(jcsText(sent.message), c.message, "message");
        const st = R.parseState(c.state);
        eq(st.role, "responder", "state is a responder");
        eq(
          jcsText(st.founding) !== jcsText(m.handshake),
          true,
          "a different founding",
        );
        eq(
          codeOf(() =>
            R.decrypt(
              { state: c.state, message: c.message, expectedAd: c.expectedAd },
              { rng: noRng, now },
            ),
          ),
          c.error,
          "decrypt error",
        );
        A2.done();
      },
    };
    for (const c of v.cases) {
      cases++;
      if (!NEG[c.name]) throw new Error(`unhandled negative case: ${c.name}`);
      try {
        NEG[c.name](c);
      } catch (e) {
        e.message = `${c.name}: ${e.message}`;
        throw e;
      }
    }
  },
};

let failed = false;
const present = readdirSync(DIR)
  .filter((f) => f.endsWith(".json"))
  .sort();
for (const f of present) {
  if (!FILES[f]) {
    console.log(`${f.padEnd(30)} -       FAIL (no check for this file)`);
    failed = true;
    continue;
  }
  [checks, cases] = [0, 0];
  try {
    FILES[f](read(f), f);
    console.log(
      `${f.padEnd(30)} ${String(cases).padStart(3)} cases ${String(checks).padStart(5)} checks  pass`,
    );
  } catch (e) {
    console.log(
      `${f.padEnd(30)} ${String(cases).padStart(3)} cases ${String(checks).padStart(5)} checks  FAIL\n    ${e.message}`,
    );
    failed = true;
  }
}
for (const f of Object.keys(FILES))
  if (!present.includes(f)) {
    console.log(`${f.padEnd(30)} -       FAIL (vector file missing)`);
    failed = true;
  }
process.exit(failed ? 1 : 0);
