// Builds vectors/v3/*.json (SPEC-2.0 §19) from fixed seeds and the §13 DRBG tape. CLI: scripts/gen-vectors-v3.ts.
//
// Every value a from-spec implementation needs is recorded: the RNG tapes, secret keys, and the
// intermediate values of §5.3, §6, §7 and §11. The generator recomputes each intermediate from the spec
// with the primitives, and throws if the library's public output disagrees, so a vector can never
// record a value the library did not produce.
import { createE2ee } from "../src/v3/e2ee.js";
import { inviteCommitment } from "../src/v3/invite.js";
import type {
  AssociatedData,
  Bundle,
  DeviceIdentity,
  E2ee,
  Invite,
  MessageV3,
  Prekey,
  SessionState,
} from "../src/v3/types.js";
import { E2eeError } from "../src/errors.js";
import { drbgRng, type TapeEntry } from "../src/drbg.js";
import { chain, digits30 } from "../src/fingerprint.js";
import {
  b64uDecode,
  b64uEncode,
  concat,
  lp,
  u16be,
  u32be,
  utf8,
} from "../src/codec.js";
import { canonicalJson, jcs } from "../src/jcs.js";
import {
  hkdfSha256,
  hmacSha256,
  kemDecaps,
  kemEncaps,
  kemKeygen,
  ops,
  sha256,
  x25519Dh,
  x25519PublicKey,
} from "../src/primitives.js";
import { kdfCk, pad, unpad } from "../src/ratchet.js";

const SUITE = "x25519-mlkem1024-chacha20poly1305-sha256-v3";
const T0 = Date.UTC(2026, 11, 1, 12, 0, 0);
const CONV = "conv-v3";
const GEN = "scripts/gen-vectors-v3.ts";
const DAY = 24 * 60 * 60 * 1000;

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const fromHex = (h: string): Uint8Array =>
  Uint8Array.from(Buffer.from(h, "hex"));
const raw = (s: string): Uint8Array => b64uDecode(s) as Uint8Array;
const b64 = b64uEncode;
const enc = new TextEncoder();
const dec = new TextDecoder();
const ZERO32 = new Uint8Array(32);
const FF32 = new Uint8Array(32).fill(0xff);

/** Seed: the label's UTF-8, zero-padded to 32 bytes (as 1.x). */
function seedFor(label: string): Uint8Array {
  const s = new Uint8Array(32);
  s.set(enc.encode(label).subarray(0, 32));
  return s;
}

const tapeJson = (t: readonly TapeEntry[]) =>
  t.map((x) => ({ purpose: x.purpose, bytes: hex(x.bytes) }));

function check(ok: boolean, what: string): void {
  if (!ok) throw new Error(`vectors-v3: ${what} disagrees with the spec`);
}

/** The error code a call throws, or "ok". */
function codeOf(f: () => unknown): string {
  try {
    f();
    return "ok";
  } catch (e) {
    if (!(e instanceof E2eeError)) throw e;
    return e.code;
  }
}

/** A state as the plain JSON object it is (candidates included: they cannot be serialised). */
const view = (s: SessionState): Record<string, unknown> =>
  JSON.parse(canonicalJson(s)) as Record<string, unknown>;

// ── Spec recomputations (§5.3, §6, §7, §11) ─────────────────────────────────

function commitmentPreimage(conv: string, b: Bundle): Uint8Array {
  return concat(
    utf8("e2ee/s3/invite"),
    lp(utf8(conv)),
    lp(utf8(b.deviceId)),
    raw(b.boxPk),
    u32be(b.prekeyId),
    raw(b.prekeyPk),
    sha256(raw(b.kemEk)),
    lp(utf8(b.suite)),
  );
}

function pskTagOf(psk: Uint8Array, conv: string, h: MessageV3["handshake"]) {
  const tagKey = hkdfSha256(ZERO32, psk, utf8("e2ee/s3/psk-tag"), 32);
  const input = concat(
    lp(utf8(conv)),
    raw(h!.initiatorBoxPk),
    raw(h!.initiatorEphPk),
    u32be(h!.prekeyId),
    sha256(raw(h!.kemCt)),
  );
  return { tagKey, input, tag: hmacSha256(tagKey, input) };
}

function x3dhInfo(p: {
  conv: string;
  aId: string;
  ikA: string;
  bId: string;
  ikB: string;
  prekeyId: number;
  spkB: string;
  kemEk: Uint8Array;
  kemCt: string;
}): Uint8Array {
  return concat(
    utf8("e2ee/s3/x3dh"),
    lp(utf8(p.conv)),
    lp(utf8(p.aId)),
    raw(p.ikA),
    lp(utf8(p.bId)),
    raw(p.ikB),
    u32be(p.prekeyId),
    raw(p.spkB),
    sha256(p.kemEk),
    sha256(raw(p.kemCt)),
  );
}

const kdfRk = (rk: Uint8Array, dh: Uint8Array) => {
  const o = hkdfSha256(rk, dh, utf8("e2ee/s3/rk"), 64);
  return [o.slice(0, 32), o.slice(32)] as const;
};

function messageKeyOf(
  mk: Uint8Array,
  ad: AssociatedData,
  ikA: string,
  ikB: string,
) {
  const adHash = sha256(concat(jcs(ad), raw(ikA), raw(ikB)));
  return {
    adHash,
    key: hkdfSha256(ZERO32, mk, concat(utf8("e2ee/s3/mk"), adHash), 32),
  };
}

const prekeyDigestOf = (prekeyId: number, pk: string, kemEk: Uint8Array) =>
  sha256(concat(u32be(prekeyId), raw(pk), sha256(kemEk)));

function idDigest(
  role: 1 | 2,
  deviceId: string,
  boxPk: string,
  tail: Uint8Array,
): Uint8Array {
  return sha256(
    concat(
      utf8("e2ee/s3/fp-id"),
      Uint8Array.of(role),
      lp(utf8(deviceId)),
      raw(boxPk),
      tail,
    ),
  );
}

// ── Parties and scripted conversations ──────────────────────────────────────

interface Clock {
  ms: number;
}

class Party {
  readonly e: E2ee;
  readonly tape: TapeEntry[];
  readonly device: DeviceIdentity;
  readonly prekeys = new Map<number, Prekey>();
  state: SessionState | null = null;

  readonly name: string;
  readonly seedLabel: string;

  constructor(name: string, deviceId: string, clock: Clock) {
    this.name = name;
    this.seedLabel = `vector-v3/${name}`;
    const seedLabel = this.seedLabel;
    const { rng, tape } = drbgRng(seedFor(seedLabel), "e2ee/v3/test");
    this.tape = tape;
    this.e = createE2ee({
      rng,
      now: () => new Date(clock.ms),
      dangerouslyAllowTestRng: true,
    });
    this.device = this.e.generateIdentity(deviceId);
  }

  json() {
    return {
      name: this.name,
      seed: hex(seedFor(this.seedLabel)),
      identity: this.device,
      tape: tapeJson(this.tape),
    };
  }
}

const adOf = (from: Party, to: Party, conv = CONV): AssociatedData => ({
  conversationId: conv,
  senderDeviceId: from.device.deviceId,
  recipientDeviceId: to.device.deviceId,
});

/** The ratchet fields of a state, for the ref to compare after each event. */
function snapshot(s: SessionState) {
  const v = view(s);
  const keep = [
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
  return Object.fromEntries(keep.filter((k) => k in v).map((k) => [k, v[k]]));
}

/** IK_A, IK_B of a state: the initiator's box key first (§7.3). */
const keysOf = (s: SessionState): [string, string] => {
  const v = view(s) as { role: string; selfBoxPk: string; peerBoxPk: string };
  return v.role === "initiator"
    ? [v.selfBoxPk, v.peerBoxPk]
    : [v.peerBoxPk, v.selfBoxPk];
};

type Tamper = [string, (m: MessageV3) => MessageV3];

class Script {
  readonly clock: Clock = { ms: T0 };
  readonly parties = new Map<string, Party>();
  readonly events: Record<string, unknown>[] = [];
  readonly messages: MessageV3[] = [];
  bundle: Bundle | null = null;
  invite: Invite | null = null;

  readonly conv = CONV;

  constructor(names: string[]) {
    for (const n of names)
      this.parties.set(n, new Party(n, `${n}-dev`, this.clock));
  }

  p(n: string): Party {
    return this.parties.get(n)!;
  }

  /** `creator` makes prekey 1, its bundle and invite (§5); `joiner` founds (§6.3). */
  found(joiner: string, creator: string, prekeyId = 1): void {
    const b = this.p(creator);
    const prekey = b.e.generatePrekey({
      conversationId: this.conv,
      prekeyId: prekeyId,
    });
    b.prekeys.set(prekeyId, prekey);
    const bundle = b.e.buildBundle({ device: b.device, prekey });
    const invite = b.e.createInvite({
      conversationId: this.conv,
      bundle,
      prekey,
    });
    this.bundle = bundle;
    this.invite = invite;
    const a = this.p(joiner);
    a.state = a.e.initiateSession({
      conversationId: this.conv,
      self: a.device,
      peerBundle: bundle,
      commitment: invite.commitment,
      psk: invite.psk,
    });
    this.events.push({
      type: "found",
      joiner,
      creator,
      prekey,
      bundle,
      invite,
      state: snapshot(a.state),
    });
  }

  send(by: string, to: string, plaintext: string, drop = false): number {
    const a = this.p(by);
    const b = this.p(to);
    const before = view(a.state!) as { cks: string };
    const [, mk] = kdfCk(raw(before.cks));
    const ad = adOf(a, b, this.conv);
    const r = a.e.encrypt({
      state: a.state!,
      plaintext: enc.encode(plaintext),
      ad,
    });
    const { adHash, key } = messageKeyOf(mk, ad, ...keysOf(a.state!));
    a.state = r.state;
    this.messages.push(r.message);
    this.events.push({
      type: "send",
      by,
      to,
      index: this.messages.length - 1,
      plaintext,
      ...(drop ? { drop } : {}),
      mk: hex(mk),
      adHash: hex(adHash),
      messageKey: b64(key),
      message: canonicalJson(r.message),
      state: snapshot(a.state),
    });
    return this.messages.length - 1;
  }

  advance(ms: number): void {
    this.clock.ms += ms;
    this.events.push({ type: "advance", ms });
  }

  /** §8 receive flow: accept when there is no state, then decrypt. A tampered message never commits. */
  recv(by: string, from: string, index: number, tamper?: Tamper): void {
    const b = this.p(by);
    const a = this.p(from);
    const m = tamper
      ? tamper[1](structuredClone(this.messages[index]!))
      : this.messages[index]!;
    const ev: Record<string, unknown> = {
      type: "recv",
      by,
      from,
      index,
      ...(tamper ? { tamper: tamper[0], message: canonicalJson(m) } : {}),
    };
    try {
      const accepted = b.state === null;
      const st =
        b.state ??
        b.e.acceptSession({
          conversationId: this.conv,
          self: b.device,
          message: m,
          lookupPrekey: (id) => b.prekeys.get(id),
        });
      if (accepted) ev["accepted"] = true;
      const prev = view(st) as {
        rk: string;
        dhs: { sk: string };
        dhr?: string;
      };
      const r = b.e.decrypt({
        state: st,
        message: m,
        expectedAd: adOf(a, b, this.conv),
      });
      const next = view(r.state) as {
        rk: string;
        cks: string;
        dhs: { sk: string };
      };
      if (m.header.dh !== prev.dhr && prev.rk !== next.rk) {
        // §7.2 / SPEC 1.x §7.6 DH ratchet step, recomputed.
        const dh1 = x25519Dh(raw(prev.dhs.sk), raw(m.header.dh));
        const [rk1, ckr] = kdfRk(raw(prev.rk), dh1);
        const dh2 = x25519Dh(raw(next.dhs.sk), raw(m.header.dh));
        const [rk2, cks] = kdfRk(rk1, dh2);
        check(b64(rk2) === next.rk && b64(cks) === next.cks, "DH ratchet");
        ev["ratchet"] = {
          dhOut1: hex(dh1),
          rk1: hex(rk1),
          ckr: hex(ckr),
          dhOut2: hex(dh2),
          rk: hex(rk2),
          cks: hex(cks),
        };
      }
      ev["plaintext"] = dec.decode(r.plaintext);
      ev["messageKey"] = b64(r.messageKey);
      if (!tamper) {
        b.state = r.state;
        ev["state"] = snapshot(r.state);
        const pk = (view(r.state) as { pendingPrekeyDelete?: number })
          .pendingPrekeyDelete;
        if (pk !== undefined) b.prekeys.delete(pk); // withSession's delete (§10)
      }
    } catch (err) {
      if (!(err instanceof E2eeError)) throw err;
      ev["error"] = err.code;
    }
    this.events.push(ev);
  }

  /** Every send's message key must equal the receiver's (§7.3), when both exist. */
  crossCheck(): void {
    const sent = new Map<number, unknown>();
    for (const e of this.events)
      if (e["type"] === "send") sent.set(e["index"] as number, e["messageKey"]);
    for (const e of this.events)
      if (e["type"] === "recv" && !e["tamper"] && e["messageKey"])
        check(
          sent.get(e["index"] as number) === e["messageKey"],
          "message key",
        );
  }

  json(description: string, extra: Record<string, unknown> = {}) {
    this.crossCheck();
    return {
      description,
      generator: GEN,
      suite: SUITE,
      conversationId: this.conv,
      startTime: new Date(T0).toISOString(),
      ...extra,
      parties: [...this.parties.values()].map((p) => p.json()),
      events: this.events,
    };
  }
}

// ── Builders ────────────────────────────────────────────────────────────────

/** Builds every v3 vector file in memory: name → exact file text. */
export function buildVectorsV3(): Record<string, string> {
  const files: Record<string, unknown> = {};

  // ── bundle-v3.json, invite-v3.json (§5) ──────────────────────────────────
  {
    const clock = { ms: T0 };
    const bob = new Party("bob", "bob-dev", clock);
    const prekey = bob.e.generatePrekey({ conversationId: CONV, prekeyId: 7 });
    const bundle = bob.e.buildBundle({ device: bob.device, prekey });
    const { ek } = kemKeygen(raw(prekey.kemSeed));
    check(b64(ek) === bundle.kemEk, "KeyGen(kemSeed)");
    check(
      b64(x25519PublicKey(raw(prekey.sk))) === prekey.pk &&
        b64(x25519PublicKey(raw(bob.device.boxSk))) === bob.device.boxPk,
      "X25519 public keys",
    );
    files["bundle-v3.json"] = {
      description:
        "generateIdentity, generatePrekey and buildBundle (SPEC-2.0 §5.1, §5.2, §13). Draws: health 32 ×2, seed 32 (identity), seed 32, kem-seed 64, psk 32 (prekey). kemEk = KeyGen(kemSeed).",
      generator: GEN,
      suite: SUITE,
      time: new Date(T0).toISOString(),
      party: bob.json(),
      prekey,
      bundle,
      kemEkSha256: hex(sha256(ek)),
    };

    const preimage = commitmentPreimage(CONV, bundle);
    const invite = bob.e.createInvite({ conversationId: CONV, bundle, prekey });
    check(invite.commitment === b64(sha256(preimage)), "commitment");
    const verify = (name: string, conv: string, b: unknown, c: string) => ({
      name,
      conversationId: conv,
      bundle: b,
      commitment: c,
      result: bob.e.verifyBundle({
        conversationId: conv,
        bundle: b as Bundle,
        commitment: c,
      }),
    });
    const other = new Party("mallory", "mallory-dev", clock);
    files["invite-v3.json"] = {
      description:
        "Invite commitment c and psk (SPEC-2.0 §5.3), and verifyBundle cases. commitmentPreimage is the hashed input.",
      generator: GEN,
      suite: SUITE,
      conversationId: CONV,
      bundle,
      prekeyPsk: prekey.psk,
      commitmentPreimage: hex(preimage),
      invite,
      verifyBundle: [
        verify(
          "the bundle and its commitment",
          CONV,
          bundle,
          invite.commitment,
        ),
        verify(
          "another conversationId",
          "conv-other",
          bundle,
          invite.commitment,
        ),
        verify(
          "boxPk swapped for another device's key",
          CONV,
          { ...bundle, boxPk: other.device.boxPk },
          invite.commitment,
        ),
        verify(
          "prekeyId changed",
          CONV,
          { ...bundle, prekeyId: 8 },
          invite.commitment,
        ),
        verify(
          "suite changed",
          CONV,
          { ...bundle, suite: "x" },
          invite.commitment,
        ),
        verify(
          "commitment not 32 bytes",
          CONV,
          bundle,
          b64(new Uint8Array(31)),
        ),
      ],
    };
  }

  // ── x3dh-v3.json (§6, §7.2, §7.3): one founding, every intermediate ──────────
  {
    const s = new Script(["alice", "bob"]);
    s.found("alice", "bob");
    const a = s.p("alice");
    const b = s.p("bob");
    const bundle = s.bundle!;
    const prekey = b.prekeys.get(1)!;
    const psk = raw(prekey.psk);
    const draws = a.tape.slice(-3);
    check(
      draws.map((d) => `${d.purpose}/${d.bytes.length}`).join() ===
        "ek/32,encaps/32,dhs/32",
      "initiate draws",
    );
    const [ek, m, dhs] = draws.map((d) => d.bytes) as [
      Uint8Array,
      Uint8Array,
      Uint8Array,
    ];
    const kemEk = raw(bundle.kemEk);
    const { ct, ss } = kemEncaps(kemEk, m);
    const dh1 = x25519Dh(raw(a.device.boxSk), raw(bundle.prekeyPk));
    const dh2 = x25519Dh(ek, raw(bundle.boxPk));
    const dh3 = x25519Dh(ek, raw(bundle.prekeyPk));
    const info = x3dhInfo({
      conv: CONV,
      aId: a.device.deviceId,
      ikA: a.device.boxPk,
      bId: bundle.deviceId,
      ikB: bundle.boxPk,
      prekeyId: 1,
      spkB: bundle.prekeyPk,
      kemEk,
      kemCt: b64(ct),
    });
    const ikm = concat(FF32, dh1, dh2, dh3, ss, psk);
    const SK = hkdfSha256(ZERO32, ikm, info, 32);
    const dhOut = x25519Dh(dhs, raw(bundle.prekeyPk));
    const [rk, cks] = kdfRk(SK, dhOut);
    const st = view(a.state!) as {
      founding: NonNullable<MessageV3["handshake"]>;
      rk: string;
      cks: string;
      responderPrekeyDigest: string;
    };
    const tag = pskTagOf(psk, CONV, st.founding);
    const digest = prekeyDigestOf(1, bundle.prekeyPk, kemEk);
    check(st.founding.kemCt === b64(ct), "kemCt");
    check(st.founding.initiatorEphPk === b64(x25519PublicKey(ek)), "EK_A");
    check(st.founding.pskTag === b64(tag.tag), "pskTag");
    check(st.rk === b64(rk) && st.cks === b64(cks), "initiator RK, CKs");
    check(st.responderPrekeyDigest === b64(digest), "responderPrekeyDigest");

    // Responder side: KeyGen + Decaps give the same SS, so the same SK (candidate rk = SK).
    const { dk } = kemKeygen(raw(prekey.kemSeed));
    check(hex(kemDecaps(dk, ct)) === hex(ss), "Decaps");
    const i0 = s.send("alice", "bob", "hello bob");
    const cand = b.e.acceptSession({
      conversationId: CONV,
      self: b.device,
      message: s.messages[i0]!,
      lookupPrekey: (id) => b.prekeys.get(id),
    });
    check((view(cand) as { rk: string }).rk === b64(SK), "responder SK");
    s.recv("bob", "alice", i0);
    s.recv("alice", "bob", s.send("bob", "alice", "hi alice"));
    files["x3dh-v3.json"] = s.json(
      "Hybrid PQXDH founding (SPEC-2.0 §6.1-§6.4, §7.2) with every intermediate, then the first message each way. Hex fields are raw bytes; struct fields are base64url as on the wire.",
      {
        handshake: {
          ek: hex(ek),
          ekPk: hex(x25519PublicKey(ek)),
          encapsM: hex(m),
          dhs: hex(dhs),
          dhsPk: hex(x25519PublicKey(dhs)),
          DH1: hex(dh1),
          DH2: hex(dh2),
          DH3: hex(dh3),
          kemCt: hex(ct),
          SS: hex(ss),
          ikm: hex(ikm),
          info: hex(info),
          SK: hex(SK),
          tagKey: hex(tag.tagKey),
          pskTagInput: hex(tag.input),
          pskTag: hex(tag.tag),
          founding: st.founding,
          responderPrekeyDigest: hex(digest),
          initiatorRatchet: { dhOut: hex(dhOut), rk: hex(rk), cks: hex(cks) },
          responderCandidate: {
            rk: hex(SK),
            dhs: { pk: prekey.pk, sk: prekey.sk },
          },
        },
      },
    );
  }

  // ── ratchet-linear-v3.json ─────────────────────────────────────────────────
  {
    const s = new Script(["alice", "bob"]);
    s.found("alice", "bob");
    for (let i = 0; i < 3; i++) {
      s.recv("bob", "alice", s.send("alice", "bob", `a${i}`));
      s.recv("alice", "bob", s.send("bob", "alice", `b${i}`));
    }
    s.recv("bob", "alice", s.send("alice", "bob", "a3"));
    s.recv("bob", "alice", s.send("alice", "bob", "a4"));
    files["ratchet-linear-v3.json"] = s.json(
      "Linear Double Ratchet (SPEC-2.0 §7): alternating turns, one DH ratchet per turn, then two in one chain.",
    );
  }

  // ── ratchet-interleaved-v3.json ────────────────────────────────────────────
  {
    const s = new Script(["alice", "bob"]);
    s.found("alice", "bob");
    s.recv("bob", "alice", s.send("alice", "bob", "a0"));
    const a1 = s.send("alice", "bob", "a1");
    const b0 = s.send("bob", "alice", "b0");
    const a2 = s.send("alice", "bob", "a2");
    const b1 = s.send("bob", "alice", "b1");
    s.recv("alice", "bob", b1);
    s.recv("bob", "alice", a2);
    s.recv("alice", "bob", b0);
    s.recv("bob", "alice", a1);
    const a3 = s.send("alice", "bob", "a3");
    const b2 = s.send("bob", "alice", "b2");
    s.recv("bob", "alice", a3);
    s.recv("alice", "bob", b2);
    files["ratchet-interleaved-v3.json"] = s.json(
      "Interleaved sends and out-of-order delivery (SPEC-2.0 §7.7): both sides send before receiving.",
    );
  }

  // ── ratchet-skip-v3.json ───────────────────────────────────────────────────
  {
    const s = new Script(["alice", "bob"]);
    s.found("alice", "bob");
    s.recv("bob", "alice", s.send("alice", "bob", "a0"));
    s.recv("alice", "bob", s.send("bob", "alice", "b0"));
    const late = [1, 2, 3].map((i) => s.send("alice", "bob", `a${i}`, true));
    const a4 = s.send("alice", "bob", "a4");
    s.recv("bob", "alice", a4); // stores skipped keys for n = 0..2 of this chain
    s.recv("bob", "alice", late[1]!);
    s.recv("bob", "alice", late[1]!); // replay → duplicate
    s.recv("bob", "alice", a4); // replay → duplicate
    s.recv("alice", "bob", s.send("bob", "alice", "b1"));
    s.recv("bob", "alice", late[0]!); // old chain, after a DH ratchet
    const a5 = s.send("alice", "bob", "a5");
    s.recv("bob", "alice", a5, [
      "header.n = Nr + MAX_SKIP + 1",
      (m) => ({ ...m, header: { ...m.header, n: m.header.n + 1001 } }),
    ]);
    s.advance(30 * DAY + 1);
    s.recv("bob", "alice", a5); // pruning runs on commit: late[2]'s key is past SKIPPED_KEY_TTL_MS
    s.recv("bob", "alice", late[2]!);
    files["ratchet-skip-v3.json"] = s.json(
      "Skipped message keys (SPEC-2.0 §7.7, §9.3): keys stored by (dh, n), used once, replays are duplicates, a skip over MAX_SKIP fails before any state change, and keys past SKIPPED_KEY_TTL_MS are pruned on the next commit.",
      {
        limits: {
          MAX_SKIP: 1000,
          MAX_SKIPPED_KEYS: 2000,
          SKIPPED_KEY_TTL_MS: 30 * DAY,
        },
      },
    );
  }

  // ── aead-ad-v3.json ────────────────────────────────────────────────────────
  {
    const s = new Script(["alice", "bob"]);
    s.found("alice", "bob");
    s.recv("bob", "alice", s.send("alice", "bob", "a0"));
    const i = s.send("alice", "bob", "bound to its ad and header");
    const flip = (b64s: string) => {
      const b = raw(b64s);
      b[0]! ^= 1;
      return b64(b);
    };
    const tampers: Tamper[] = [
      [
        "header.pn changed",
        (m) => ({ ...m, header: { ...m.header, pn: m.header.pn + 1 } }),
      ],
      ["nonce bit flipped", (m) => ({ ...m, nonce: flip(m.nonce) })],
      [
        "ciphertext bit flipped",
        (m) => ({ ...m, ciphertext: flip(m.ciphertext) }),
      ],
      [
        "ad.recipientDeviceId changed",
        (m) => ({ ...m, ad: { ...m.ad, recipientDeviceId: "carol-dev" } }),
      ],
      [
        "ad.conversationId changed",
        (m) => ({ ...m, ad: { ...m.ad, conversationId: "conv-other" } }),
      ],
      ["suite changed", (m) => ({ ...m, suite: "x" as never })],
    ];
    for (const t of tampers) s.recv("bob", "alice", i, t);
    s.recv("bob", "alice", i);
    files["aead-ad-v3.json"] = s.json(
      "AEAD and AD binding (SPEC-2.0 §7.3, §7.7): aad = JCS({v, suite, ad, header, handshake?}); mk' binds adHash = SHA-256(JCS(ad) ‖ IK_A ‖ IK_B). Tampered copies never commit; the untouched message then decrypts. expectedAd is always the true (sender, recipient) AD.",
    );
  }

  // ── handshake-resend-v3.json ───────────────────────────────────────────────
  {
    const s = new Script(["alice", "bob"]);
    s.found("alice", "bob");
    const lost = s.send("alice", "bob", "first, delayed", true);
    const resend = s.send("alice", "bob", "second, carries the handshake too");
    s.recv("bob", "alice", resend);
    s.recv("bob", "alice", lost); // same founding handshake → routes to the session, skipped key
    s.recv("bob", "alice", resend); // replay of a founding message → duplicate
    s.recv("alice", "bob", s.send("bob", "alice", "ack"));
    s.recv("bob", "alice", s.send("alice", "bob", "no handshake now"));
    files["handshake-resend-v3.json"] = s.json(
      "Founding resend (SPEC-2.0 §6.3, §7.6, §7.7, §8): every initiator message carries the founding handshake while pending; the responder accepts once, later copies route to the one session, a replay is a duplicate, and the first decrypt by the initiator clears pending.",
    );
  }

  // ── report-v3.json (§12) ───────────────────────────────────────────────────
  {
    const s = new Script(["alice", "bob"]);
    s.found("alice", "bob");
    const i = s.send("alice", "bob", "report me ✓");
    s.recv("bob", "alice", i);
    const b = s.p("bob");
    const ev = s.events.at(-1)!;
    const d = b.e.buildReportDisclosure([
      {
        envelopeId: "env-1",
        message: s.messages[i]!,
        messageKey: raw(ev["messageKey"] as string),
        plaintext: enc.encode(ev["plaintext"] as string),
      },
    ]);
    const item = d.items[0]!;
    const m = s.messages[i]!;
    const cases = [
      ["valid (a founding message, with its handshake)", item],
      ["wrong messageKey", { ...item, messageKey: b64(new Uint8Array(32)) }],
      ["altered plaintext", { ...item, plaintext: "report me ✗" }],
      ["truncated plaintext", { ...item, plaintext: "report me" }],
      [
        "header.n changed",
        { ...item, message: { ...m, header: { ...m.header, n: 1 } } },
      ],
      [
        "handshake removed",
        { ...item, message: (({ handshake: _h, ...r }) => r)(m) },
      ],
      ["empty envelopeId", { ...item, envelopeId: "" }],
    ] as const;
    files["report-v3.json"] = s.json(
      "Report disclosure v3 (SPEC-2.0 §12, SPEC 1.x §14): the reporter discloses the message and its mk'; a verifier opens it with aad = JCS({v, suite, ad, header, handshake?}) and compares the plaintext.",
      {
        disclosure: d,
        verify: cases.map(([name, it]) => ({
          name,
          item: it,
          result: b.e.verifyReportDisclosureItem(it as never),
        })),
      },
    );
  }

  // ── safety-number-v2.json (§11) ────────────────────────────────────────────
  {
    const s = new Script(["alice", "bob"]);
    s.found("alice", "bob");
    s.recv("bob", "alice", s.send("alice", "bob", "a0"));
    const a = s.p("alice");
    const b = s.p("bob");
    const sa = view(a.state!) as {
      responderPrekeyDigest: string;
      founding: unknown;
    };
    const foundingDigest = sha256(jcs(sa.founding));
    const dA = idDigest(1, a.device.deviceId, a.device.boxPk, foundingDigest);
    const dB = idDigest(
      2,
      b.device.deviceId,
      b.device.boxPk,
      raw(sa.responderPrekeyDigest),
    );
    const fA = chain(dA, a.device.deviceId).slice(0, 32);
    const fB = chain(dB, b.device.deviceId).slice(0, 32);
    const [x, y] = [digits30(fA), digits30(fB)];
    const digits = x < y ? x + y : y + x;
    const snA = a.e.safetyNumber(a.state!);
    const snB = b.e.safetyNumber(b.state!);
    check(
      snA.digits === digits && snB.digits === digits,
      "safety number digits",
    );
    check(hex(snA.qrPayload) === hex(concat(u16be(2), fA, fB)), "qrPayload");
    files["safety-number-v2.json"] = {
      description:
        "Safety numbers v2 (SPEC-2.0 §11): idDigest per role, the SPEC 1.x §12 chain (5,200 SHA-512 iterations) over it with deviceId as stableId, Fp32 = first 32 bytes, digits30, sorted concatenation; qrPayload = u16be(2) ‖ localFp32 ‖ remoteFp32.",
      generator: GEN,
      version: 2,
      iterations: 5200,
      initiator: {
        deviceId: a.device.deviceId,
        boxPk: a.device.boxPk,
        founding: sa.founding,
        foundingDigest: hex(foundingDigest),
        idDigest: hex(dA),
        fp32: hex(fA),
        digits30: x,
      },
      responder: {
        deviceId: b.device.deviceId,
        boxPk: b.device.boxPk,
        responderPrekeyDigest: sa.responderPrekeyDigest,
        idDigest: hex(dB),
        fp32: hex(fB),
        digits30: y,
      },
      digits,
      groups: snA.groups,
      qrPayloadInitiator: hex(snA.qrPayload),
      qrPayloadResponder: hex(snB.qrPayload),
      verify: [
        {
          name: "each side scans the other",
          result:
            a.e.verifySafetyNumberPayload(snA, snB.qrPayload) &&
            b.e.verifySafetyNumberPayload(snB, snA.qrPayload),
        },
        {
          name: "a side scans itself",
          result: a.e.verifySafetyNumberPayload(snA, snA.qrPayload),
        },
        {
          name: "version 1 payload",
          result: a.e.verifySafetyNumberPayload(
            snA,
            concat(u16be(1), snB.qrPayload.subarray(2)),
          ),
        },
      ],
    };
  }

  // ── state-schema-v3.json (§9) ──────────────────────────────────────────────
  {
    const s = new Script(["alice", "bob"]);
    s.found("alice", "bob");
    s.send("alice", "bob", "a0", true);
    s.recv("bob", "alice", s.send("alice", "bob", "a1"));
    const a = s.p("alice");
    const b = s.p("bob");
    const ini = a.e.serializeState(a.state!);
    const res = b.e.serializeState(b.state!);
    const I = JSON.parse(ini) as Record<string, unknown>;
    const R = JSON.parse(res) as Record<string, unknown>;
    const other = x25519PublicKey(seedFor("other"));
    const without = (o: Record<string, unknown>, k: string) =>
      Object.fromEntries(Object.entries(o).filter(([x]) => x !== k));
    const variants: Array<[string, unknown]> = [
      ["initiator, pending", I],
      [
        "responder after its first decrypt, a0 undelivered (one skipped key)",
        R,
      ],
      ["v 2", { ...I, v: 2 }],
      ["suite changed", { ...I, suite: "x" }],
      ["unknown field", { ...I, extra: 1 }],
      ["selfBoxPk equals peerBoxPk", { ...I, peerBoxPk: I["selfBoxPk"] }],
      [
        "founding.initiatorBoxPk is not the initiator's",
        {
          ...I,
          founding: {
            ...(I["founding"] as object),
            initiatorBoxPk: b64(other),
          },
        },
      ],
      [
        "pending on a responder",
        { ...R, pending: { createdAt: R["createdAt"] } },
      ],
      ["pendingPrekeyDelete on an initiator", { ...I, pendingPrekeyDelete: 1 }],
      [
        "dhs.pk does not match dhs.sk",
        { ...I, dhs: { ...(I["dhs"] as object), pk: b64(other) } },
      ],
      ["initiator without cks", without(I, "cks")],
      ["responder without ckr", without(R, "ckr")],
      ["ckr without dhr", without(R, "dhr")],
      ["ns out of range", { ...I, ns: 2 ** 31 }],
      [
        "empty skipped group",
        {
          ...R,
          skipped: [
            { dh: (R["skipped"] as Array<{ dh: string }>)[0]!.dh, keys: [] },
          ],
        },
      ],
      [
        "prevRemoteDh over 64",
        { ...I, prevRemoteDh: Array(65).fill(b64(other)) },
      ],
      ["BRNR 1.x state (v 2 with sessions)", { v: 2, sessions: [] }],
    ];
    files["state-schema-v3.json"] = {
      description:
        "SessionStateV3 parse (SPEC-2.0 §9.1, §9.2): strict schema, then invariants. result is parseState's outcome: ok, or the error code.",
      generator: GEN,
      cases: variants.map(([name, v]) => {
        const text = typeof v === "string" ? v : JSON.stringify(v);
        return {
          name,
          serialized: text,
          result: codeOf(() => a.e.parseState(text)),
        };
      }),
    };
    check(
      (
        files["state-schema-v3.json"] as { cases: Array<{ result: string }> }
      ).cases
        .slice(0, 2)
        .every((c) => c.result === "ok"),
      "valid states",
    );
  }

  // ── wire-size-v3.json (§15) ────────────────────────────────────────────────
  {
    const clock = { ms: T0 };
    const conv = "c".repeat(128);
    const a = new Party("wire-a", "a".repeat(128), clock);
    const b = new Party("wire-b", "b".repeat(128), clock);
    const prekey = b.e.generatePrekey({
      conversationId: conv,
      prekeyId: 2 ** 31 - 1,
    });
    const bundle = b.e.buildBundle({ device: b.device, prekey });
    const invite = b.e.createInvite({ conversationId: conv, bundle, prekey });
    const st = a.e.initiateSession({
      conversationId: conv,
      self: a.device,
      peerBundle: bundle,
      commitment: invite.commitment,
      psk: invite.psk,
    });
    const j = JSON.parse(a.e.serializeState(st)) as { ns: number; pn: number };
    j.ns = 2 ** 31 - 2;
    j.pn = 2 ** 31 - 1;
    const { message } = a.e.encrypt({
      state: a.e.parseState(JSON.stringify(j)),
      plaintext: new Uint8Array(8192).fill(0x41),
      ad: {
        conversationId: conv,
        senderDeviceId: a.device.deviceId,
        recipientDeviceId: b.device.deviceId,
      },
    });
    const wire = canonicalJson(message);
    const bytes = enc.encode(wire).length;
    if (bytes > 16384) throw new Error("wire-size over MAX_WIRE_BYTES");
    files["wire-size-v3.json"] = {
      description:
        "Worst-case MessageV3 (SPEC-2.0 §15): 128-byte ids, prekeyId 2^31−1, Ns 2^31−2, PN 2^31−1, the founding handshake attached, 8,192-byte plaintext. JCS size must be ≤ MAX_WIRE_BYTES (16,384).",
      generator: GEN,
      tapes: { a: tapeJson(a.tape), b: tapeJson(b.tape) },
      message: wire,
      bytes,
      maxWireBytes: 16384,
    };
  }

  // ── negative-v3.json (§19 negatives) ───────────────────────────────────────
  {
    const s = new Script(["alice", "bob"]);
    s.found("alice", "bob");
    const a = s.p("alice");
    const b = s.p("bob");
    const bundle = s.bundle!;
    const invite = s.invite!;
    const prekey = b.prekeys.get(1)!;
    const i0 = s.send("alice", "bob", "founding");
    const m0 = s.messages[i0]!;
    const accept = (m: MessageV3, p: Prekey = prekey) =>
      b.e.acceptSession({
        conversationId: CONV,
        self: b.device,
        message: m,
        lookupPrekey: (id) => (id === p.prekeyId ? p : undefined),
      });
    const cases: Record<string, unknown>[] = [];

    // 1. Wrong psk: the initiator holds a psk that is not the prekey's. Fails at pskTag, zero ML-KEM ops.
    {
      const wrong = b64(seedFor("wrong-psk"));
      const x = new Party("alice-wrong-psk", "alice-dev", s.clock);
      const st = x.e.initiateSession({
        conversationId: CONV,
        self: x.device,
        peerBundle: bundle,
        commitment: invite.commitment,
        psk: wrong,
      });
      const { message } = x.e.encrypt({
        state: st,
        plaintext: enc.encode("x"),
        ad: {
          conversationId: CONV,
          senderDeviceId: "alice-dev",
          recipientDeviceId: b.device.deviceId,
        },
      });
      const k0 = ops.kemKeygen + ops.kemDecaps;
      const error = codeOf(() => accept(message));
      const kemOps = ops.kemKeygen + ops.kemDecaps - k0;
      check(error === "E2EE_DECRYPT_FAILED" && kemOps === 0, "wrong psk");
      cases.push({
        name: "wrong psk",
        call: "acceptSession",
        initiatorPsk: wrong,
        initiator: x.json(),
        responder: b.json(),
        prekey,
        message: canonicalJson(message),
        error,
        kemOps,
      });
    }

    // 2. A bundle that fails the commitment: boxPk swapped (a server substituting its own key).
    {
      const m = new Party("mallory", "mallory-dev", s.clock);
      const forged = { ...bundle, boxPk: m.device.boxPk };
      const error = codeOf(() =>
        a.e.initiateSession({
          conversationId: CONV,
          self: a.device,
          peerBundle: forged,
          commitment: invite.commitment,
          psk: invite.psk,
        }),
      );
      check(error === "E2EE_IDENTITY_MISMATCH", "bad commitment");
      cases.push({
        name: "bundle fails the commitment",
        call: "initiateSession",
        conversationId: CONV,
        self: a.device,
        peerBundle: forged,
        commitment: invite.commitment,
        psk: invite.psk,
        error,
      });
    }

    // 3. kemCt with one bit flipped, pskTag recomputed with the true psk (an invite holder's forgery):
    //    accept succeeds with the implicit-rejection SS, and the first decrypt fails.
    {
      const ct = raw(m0.handshake!.kemCt);
      ct[100]! ^= 0x01;
      const h = { ...m0.handshake!, kemCt: b64(ct) };
      h.pskTag = b64(pskTagOf(raw(prekey.psk), CONV, h).tag);
      const forged: MessageV3 = { ...m0, handshake: h };
      const { dk } = kemKeygen(raw(prekey.kemSeed));
      const ssRejected = kemDecaps(dk, ct);
      let acceptResult = "ok";
      let error = "none";
      try {
        const cand = accept(forged);
        error = codeOf(() =>
          b.e.decrypt({ state: cand, message: forged, expectedAd: m0.ad }),
        );
      } catch (e) {
        if (!(e instanceof E2eeError)) throw e;
        acceptResult = e.code;
      }
      check(
        acceptResult === "ok" && error === "E2EE_DECRYPT_FAILED",
        "kemCt flip",
      );
      cases.push({
        name: "kemCt bit flipped (pskTag valid)",
        call: "acceptSession then decrypt",
        flippedByte: 100,
        responder: b.json(),
        prekey,
        message: canonicalJson(forged),
        ssRejected: hex(ssRejected),
        acceptResult,
        error,
      });
    }

    // 4. kemEk with an unreduced coefficient.
    {
      const ek = raw(bundle.kemEk);
      ek[0] = 0xff;
      ek[1] = ek[1]! | 0x0f; // first coefficient 0xfff = 4095 ≥ q = 3329
      const bad = { ...bundle, kemEk: b64(ek) };
      const error = codeOf(() => a.e.parseBundle(bad));
      check(error === "E2EE_INVALID_KEY", "unreduced kemEk");
      cases.push({
        name: "kemEk with an unreduced coefficient",
        call: "parseBundle",
        bundle: bad,
        error,
      });
    }

    // 5 and 6 need an established pair.
    s.recv("bob", "alice", i0);
    s.recv("alice", "bob", s.send("bob", "alice", "ack"));

    // 5. A handshake sent to an initiator.
    {
      const r = s.messages[s.messages.length - 1]!;
      const m = {
        ...r,
        handshake: (view(a.state!) as { founding: never }).founding,
      };
      const error = codeOf(() =>
        a.e.decrypt({ state: a.state!, message: m, expectedAd: r.ad }),
      );
      check(error === "E2EE_INVALID_INPUT", "handshake to initiator");
      cases.push({
        name: "handshake sent to an initiator",
        call: "decrypt",
        state: a.e.serializeState(a.state!),
        message: canonicalJson(m),
        expectedAd: r.ad,
        error,
      });
    }

    // 6. A second founding handshake to a responder: the leaked invite used again under alice's identity.
    {
      const x = new Party("alice-again", "alice-dev", s.clock);
      const st = x.e.initiateSession({
        conversationId: CONV,
        self: a.device,
        peerBundle: bundle,
        commitment: invite.commitment,
        psk: invite.psk,
      });
      const { message } = x.e.encrypt({
        state: st,
        plaintext: enc.encode("me too"),
        ad: m0.ad,
      });
      const error = codeOf(() =>
        b.e.decrypt({ state: b.state!, message, expectedAd: m0.ad }),
      );
      check(error === "E2EE_SESSION_EXISTS", "second founding");
      cases.push({
        name: "second founding handshake to a responder",
        call: "decrypt",
        secondInitiator: x.json(),
        state: b.e.serializeState(b.state!),
        message: canonicalJson(message),
        expectedAd: m0.ad,
        error,
      });
    }
    // 7. A prekey of another conversation (security review 2026-12-04): Mallory holds the invite for
    //    conversation "conv-other" and founds CONV with that prekey's bundle, committing to it herself.
    //    acceptSession refuses at §6.4 step 4 with zero ML-KEM ops. The other prekey comes from its own
    //    tape, so bob's tape is unchanged.
    {
      const other = "conv-other";
      const g = new Party("bob-other-prekey", "bob-other-prekey", s.clock);
      const pk2 = g.e.generatePrekey({ conversationId: other, prekeyId: 2 });
      const bundle2 = g.e.buildBundle({ device: b.device, prekey: pk2 });
      const inv2 = g.e.createInvite({
        conversationId: other,
        bundle: bundle2,
        prekey: pk2,
      });
      const m = new Party("mallory-xconv", "alice-dev", s.clock);
      const commitment = b64(inviteCommitment(CONV, bundle2));
      const st = m.e.initiateSession({
        conversationId: CONV,
        self: m.device,
        peerBundle: bundle2,
        commitment,
        psk: inv2.psk,
      });
      const { message } = m.e.encrypt({
        state: st,
        plaintext: enc.encode("hi, I am alice"),
        ad: {
          conversationId: CONV,
          senderDeviceId: "alice-dev",
          recipientDeviceId: b.device.deviceId,
        },
      });
      const k0 = ops.kemKeygen + ops.kemDecaps;
      const error = codeOf(() => accept(message, pk2));
      const kemOps = ops.kemKeygen + ops.kemDecaps - k0;
      check(
        error === "E2EE_PREKEY_UNKNOWN" && kemOps === 0,
        "prekey of another conversation",
      );
      cases.push({
        name: "prekey of another conversation",
        call: "acceptSession",
        conversationId: CONV,
        prekey: pk2,
        prekeyParty: g.json(),
        bundle: bundle2,
        invite: inv2,
        commitment,
        initiator: m.json(),
        responder: b.json(),
        message: canonicalJson(message),
        error,
        kemOps,
      });
    }
    files["negative-v3.json"] = {
      description:
        "The six SPEC-2.0 §19 negative vectors, and a prekey of another conversation (§5.1, §6.4 step 4). Each case is self-contained: its inputs, the call, and the expected error code.",
      generator: GEN,
      suite: SUITE,
      conversationId: CONV,
      startTime: new Date(T0).toISOString(),
      cases,
    };
  }

  // ── padding.json (§7.5, unchanged from 1.x) ────────────────────────────────
  {
    const lengths = [
      0, 1, 60, 61, 124, 125, 252, 253, 508, 509, 1020, 1021, 2044, 2045, 4092,
      4093, 8192,
    ];
    const bad = (len: number, size: number, tail = 0) => {
      const b = new Uint8Array(size);
      b.set([len >>> 24, (len >>> 16) & 255, (len >>> 8) & 255, len & 255]);
      if (tail) b[size - 1] = tail;
      return b;
    };
    const neg: Array<[string, Uint8Array]> = [
      ["non-zero padding byte", bad(3, 64, 1)],
      ["length larger than the bucket", bad(61, 64)],
      ["non-minimal bucket", bad(3, 128)],
      ["not a bucket size", bad(3, 100)],
      ["shorter than the length prefix", new Uint8Array(3)],
    ];
    files["padding.json"] = {
      description:
        "pad/unpad (SPEC-2.0 §7.5 = SPEC 1.x §7.5): bucket edges; 8193 → E2EE_PLAINTEXT_TOO_LARGE; bad padding → E2EE_INVALID_PADDING",
      buckets: [64, 128, 256, 512, 1024, 2048, 4096, 8196],
      valid: lengths.map((n) => {
        const p = Uint8Array.from({ length: n }, (_, i) => (i * 7 + 1) & 255);
        const padded = pad(p);
        check(hex(unpad(padded)) === hex(p), "pad round trip");
        return { plaintextLength: n, plaintext: hex(p), padded: hex(padded) };
      }),
      tooLarge: { plaintextLength: 8193, error: "E2EE_PLAINTEXT_TOO_LARGE" },
      invalid: neg.map(([why, b]) => ({
        why,
        padded: hex(b),
        error: codeOf(() => unpad(b)),
      })),
    };
  }

  // ── fingerprint.json (the chain only, §11) ─────────────────────────────────
  {
    const alice = fromHex(
      "0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868",
    );
    const bob = fromHex(
      "05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b",
    );
    const fa = chain(alice, "+14152222222").slice(0, 32);
    const fb = chain(bob, "+14153333333").slice(0, 32);
    const [x, y] = [digits30(fa), digits30(fb)];
    files["fingerprint.json"] = {
      description:
        "The libsignal displayable-fingerprint chain (SPEC 1.x §12, used by SPEC-2.0 §11), fed the 33-byte serialized keys of the libsignal test.",
      source:
        "libsignal rust/protocol/src/fingerprint.rs tests (test values only; AGPL code not copied), commit b2a5c30f3245c1bcad04b27b1e752a38321c793d, fetched 2026-10-22",
      iterations: 5200,
      libsignal: {
        aliceIdentity: hex(alice),
        aliceStableId: "+14152222222",
        bobIdentity: hex(bob),
        bobStableId: "+14153333333",
        aliceFp32: hex(fa),
        bobFp32: hex(fb),
        displayable: x < y ? x + y : y + x,
      },
    };
  }

  // ── jcs.json (unchanged from 1.x) ──────────────────────────────────────────
  {
    const k1 = new Uint8Array(32).fill(0x3e);
    const k2 = new Uint8Array(32).fill(0xfb);
    const odd = { "€": "e", "\r": "r", "1": "o", ö: "x", "😀": "g", דּ: "h" };
    const esc = { s: '\u0000\b\t\n\f\r"\\/\u007f' };
    files["jcs.json"] = {
      description:
        "RFC 8785 subset (SPEC 1.x §4.6) and raw-bytes ordering (SPEC 1.x §1)",
      cases: [
        {
          input: { b: "2", a: "1", aa: [] },
          output: '{"a":"1","aa":[],"b":"2"}',
        },
        { input: odd, output: canonicalJson(odd) },
        { input: esc, output: canonicalJson(esc) },
        { input: { n: [0, 1, 2147483647] }, output: '{"n":[0,1,2147483647]}' },
      ],
      rawOrder: {
        a: b64(k1),
        b: b64(k2),
        rawBytesOrder: "a < b",
        textOrder: b64(k1) < b64(k2) ? "a < b" : "b < a",
      },
    };
  }

  return Object.fromEntries(
    Object.entries(files).map(([n, d]) => [
      n,
      JSON.stringify(d, null, 1) + "\n",
    ]),
  );
}
