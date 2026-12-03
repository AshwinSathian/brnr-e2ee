// Independent reference implementation of protocol v3, written from SPEC-2.0.md and SPEC.md (1.x) only.
// Dev-only, never shipped. node:crypto only: X25519, HKDF/HMAC/SHA-2/SHA-3, ChaCha20-Poly1305 and
// ML-KEM-1024 (OpenSSL 3.5). node:crypto takes no caller randomness for encapsulation, so
// `initiateSession` takes an `encaps(kemEk, m)` callback (SPEC-2.0 §19 "Open").
import crypto from "node:crypto";

export const SUITE = "x25519-mlkem1024-chacha20poly1305-sha256-v3";
export const MAX_INT = 2 ** 31 - 1;
export const MAX_PLAINTEXT_BYTES = 8192;
export const MAX_WIRE_BYTES = 16384;
export const MAX_SKIP = 1000;
export const MAX_SKIPPED_KEYS = 2000;
export const SKIPPED_KEY_TTL_MS = 30 * 24 * 3600 * 1000;
export const MAX_PREV_REMOTE_DH = 64;
export const FUTURE_STAMP_TOLERANCE_MS = 24 * 3600 * 1000;
export const FINGERPRINT_ITERATIONS = 5200;
export const SAFETY_NUMBER_VERSION = 2;
export const BUCKETS = [64, 128, 256, 512, 1024, 2048, 4096, 8196];
const KEM_EK = 1568;
const KEM_CT = 1568;

export class E2eeError extends Error {
  constructor(code, why) {
    super(why ? `${code} (${why})` : code);
    this.code = code;
  }
}
const fail = (code, why) => {
  throw new E2eeError(code, why);
};
const IN = "E2EE_INVALID_INPUT";
const ST = "E2EE_INVALID_STATE";

// ── Bytes (1.x §1) ───────────────────────────────────────────────────────────
export const enc = (s) => Buffer.from(s, "utf8");
export const cat = (...xs) => Buffer.concat(xs.map((x) => Buffer.from(x)));
export const hex = (b) => Buffer.from(b).toString("hex");
export const b64u = (b) => Buffer.from(b).toString("base64url");
/** Strict base64url (1.x §4.1): alphabet, no padding, canonical re-encoding. null on failure. */
export function unb64u(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s)) return null;
  const b = Buffer.from(s, "base64url");
  return b64u(b) === s ? b : null;
}
export const u16 = (x) => Buffer.from([(x >>> 8) & 255, x & 255]);
export const u32 = (x) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(x);
  return b;
};
export const lp = (x) => {
  if (x.length >= 65536) throw new Error("lp: too long");
  return cat(u16(x.length), x);
};
const zero32 = Buffer.alloc(32);
const L = (s) => enc(`e2ee/s3/${s}`); // SPEC-2.0 §4

// ── Hashes, MAC, KDF ────────────────────────────────────────────────────────
const digest = (alg, xs) =>
  crypto
    .createHash(alg)
    .update(cat(...xs))
    .digest();
export const sha256 = (...xs) => digest("sha256", xs);
export const sha512 = (...xs) => digest("sha512", xs);
export const hmac = (k, m) => crypto.createHmac("sha256", k).update(m).digest();
export const hkdf = (salt, ikm, info, len) =>
  Buffer.from(crypto.hkdfSync("sha256", ikm, salt, info, len));
export const ctEq = (a, b) =>
  a.length === b.length && crypto.timingSafeEqual(a, b);

// ── X25519 (RFC 7748, through DER wrappers; 1.x §4.2) ────────────────────────
const X_PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const X_SPKI = Buffer.from("302a300506032b656e032100", "hex");
const xPriv = (sk) =>
  crypto.createPrivateKey({
    key: cat(X_PKCS8, sk),
    format: "der",
    type: "pkcs8",
  });
export const xPub = (sk) =>
  crypto
    .createPublicKey(xPriv(sk))
    .export({ format: "der", type: "spki" })
    .subarray(-32);
export function xDh(sk, pk) {
  const out = crypto.diffieHellman({
    privateKey: xPriv(sk),
    publicKey: crypto.createPublicKey({
      key: cat(X_SPKI, pk),
      format: "der",
      type: "spki",
    }),
  });
  if (out.every((b) => b === 0)) fail("E2EE_INVALID_KEY", "all-zero X25519");
  return out;
}
/** Canonical X25519 public key: bit 255 clear and u < 2^255 − 19 (1.x §4.2). */
export function xCanonical(pk) {
  if (pk[31] & 0x80) return false;
  if (pk[31] !== 0x7f) return true;
  for (let i = 30; i >= 1; i--) if (pk[i] !== 0xff) return true;
  return pk[0] < 0xed;
}

// ── ChaCha20-Poly1305 (RFC 8439) ─────────────────────────────────────────────
export function seal(key, nonce, pt, aad) {
  const c = crypto.createCipheriv("chacha20-poly1305", key, nonce, {
    authTagLength: 16,
  });
  c.setAAD(aad, { plaintextLength: pt.length });
  return cat(c.update(pt), c.final(), c.getAuthTag());
}
export function open(key, nonce, ct, aad) {
  if (ct.length < 16) return null;
  try {
    const d = crypto.createDecipheriv("chacha20-poly1305", key, nonce, {
      authTagLength: 16,
    });
    d.setAAD(aad, { plaintextLength: ct.length - 16 });
    d.setAuthTag(ct.subarray(ct.length - 16));
    return cat(d.update(ct.subarray(0, ct.length - 16)), d.final());
  } catch {
    return null;
  }
}

// ── ML-KEM-1024 (FIPS 203; SPEC-2.0 §3, §19) ─────────────────────────────────
// PKCS#8 with OID 2.16.840.1.101.3.4.4.3 and private key CHOICE seed [0] IMPLICIT OCTET STRING (64).
const KEM_PKCS8 = Buffer.from(
  "3054020100300b060960864801650304040304428040",
  "hex",
);
/** Counts ML-KEM operations, for the "wrong psk" negative (SPEC-2.0 §19). */
export const kemOps = { keygen: 0, decaps: 0 };
/** KeyGen_internal(d = seed[0..32], z = seed[32..64]) → (kemEk, dk). */
export function kemKeyGen(seed) {
  kemOps.keygen++;
  const dk = crypto.createPrivateKey({
    key: cat(KEM_PKCS8, seed),
    format: "der",
    type: "pkcs8",
  });
  const ek = crypto
    .createPublicKey(dk)
    .export({ format: "der", type: "spki" })
    .subarray(-KEM_EK);
  return { ek: Buffer.from(ek), dk };
}
export function kemDecaps(dk, ct) {
  kemOps.decaps++;
  return Buffer.from(crypto.decapsulate(dk, ct));
}
/** FIPS 203 §7.2 encapsulation-key check: length, and every 12-bit coefficient < q = 3329. */
export function kemEkValid(ek) {
  if (ek.length !== KEM_EK) return false;
  for (let i = 0; i < 1536; i += 3) {
    const c0 = ek[i] | ((ek[i + 1] & 0x0f) << 8);
    const c1 = (ek[i + 1] >> 4) | (ek[i + 2] << 4);
    if (c0 >= 3329 || c1 >= 3329) return false;
  }
  return true;
}
const sha3 = (bits, ...xs) => digest(`sha3-${bits}`, xs);
/** FIPS 203 Alg. 17 line 1: K = G(m ‖ H(ek))[0..32], computed without node's KEM. */
export const kemKeyFromM = (ek, m) =>
  sha3(512, m, sha3(256, ek)).subarray(0, 32);
/** FIPS 203 Alg. 18 line 7: the implicit-rejection key J(z ‖ c). */
export const kemRejectKey = (z, ct) =>
  crypto
    .createHash("shake256", { outputLength: 32 })
    .update(cat(z, ct))
    .digest();
/** FIPS 203 Alg. 13 line 1, k = 4: ek ends with ρ = G(d ‖ k)[0..32]. */
export const kemRho = (d) => sha3(512, d, [4]).subarray(0, 32);

// ── JCS subset (1.x §4.6) ────────────────────────────────────────────────────
export function jcsText(v) {
  if (typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isInteger(v) || v < 0 || v > MAX_INT || Object.is(v, -0))
      throw new Error("jcs: number");
    return String(v);
  }
  if (Array.isArray(v)) return `[${v.map(jcsText).join(",")}]`;
  if (v && typeof v === "object") {
    const ks = Object.keys(v).filter((k) => v[k] !== undefined);
    ks.sort((a, b) => {
      for (let i = 0; i < Math.min(a.length, b.length); i++)
        if (a.charCodeAt(i) !== b.charCodeAt(i))
          return a.charCodeAt(i) - b.charCodeAt(i);
      return a.length - b.length;
    });
    return `{${ks.map((k) => `${JSON.stringify(k)}:${jcsText(v[k])}`).join(",")}}`;
  }
  throw new Error("jcs: value");
}
export const jcs = (v) => enc(jcsText(v));

// ── HMAC-DRBG tape (SP 800-90A §10.1.2; SPEC-2.0 §13) ───────────────────────
export function drbg(seedHex) {
  let K = Buffer.alloc(32);
  let V = Buffer.alloc(32, 1);
  const update = (p) => {
    K = hmac(K, cat(V, [0], p));
    V = hmac(K, V);
    if (p.length) {
      K = hmac(K, cat(V, [1], p));
      V = hmac(K, V);
    }
  };
  update(cat(Buffer.from(seedHex, "hex"), enc("e2ee/v3/test")));
  return (n) => {
    const out = [];
    for (let len = 0; len < n; len += 32) out.push((V = hmac(K, V)));
    update(Buffer.alloc(0));
    return cat(...out).subarray(0, n);
  };
}
/** An rng that draws from the DRBG and asserts each draw's purpose, length and bytes against `entries`. */
export function tape(seedHex, entries) {
  const gen = drbg(seedHex);
  let i = 0;
  const draw = (n, purpose) => {
    const e = entries[i++];
    if (!e || e.purpose !== purpose || e.bytes.length !== 2 * n)
      throw new Error(
        `tape: draw ${i - 1} wanted ${purpose} ${n}, have ${e?.purpose} ${e && e.bytes.length / 2}`,
      );
    const b = gen(n);
    if (hex(b) !== e.bytes)
      throw new Error(`tape: draw ${i - 1} differs from the DRBG`);
    return b;
  };
  draw.done = () => i === entries.length;
  draw.at = () => i;
  return draw;
}
/** createE2ee's health check (1.x §15). */
export function healthCheck(rng) {
  const a = rng(32, "health");
  const b = rng(32, "health");
  if (a.every((x) => x === 0) || b.every((x) => x === 0) || a.equals(b))
    fail("E2EE_RNG_UNAVAILABLE");
}

// ── Field rules (1.x §4, SPEC-2.0 §3) ────────────────────────────────────────
const isPlain = (o) =>
  o !== null &&
  typeof o === "object" &&
  !Array.isArray(o) &&
  [Object.prototype, null].includes(Object.getPrototypeOf(o));
function shape(o, req, opt, code) {
  if (!isPlain(o)) fail(code, "not a plain object");
  for (const k of Object.keys(o))
    if (!req.includes(k) && !opt.includes(k)) fail(code, `unknown ${k}`);
  for (const k of req)
    if (!Object.hasOwn(o, k) || o[k] === undefined) fail(code, `missing ${k}`);
  for (const k of opt)
    if (Object.hasOwn(o, k) && o[k] === undefined) fail(code, `undefined ${k}`);
}
const has = (o, k) => Object.hasOwn(o, k);
function fixed(s, n, code, what = "field") {
  if (typeof s !== "string" || s.length !== Math.ceil((4 * n) / 3))
    fail(code, `${what} length`);
  const b = unb64u(s);
  if (!b || b.length !== n) fail(code, `${what} base64url`);
  return b;
}
function xKey(s, code, what = "key") {
  const b = fixed(s, 32, code, what);
  if (!xCanonical(b)) fail(code, `${what} not canonical`);
  return b;
}
function id(s, code, what = "id") {
  if (
    typeof s !== "string" ||
    !/^[A-Za-z0-9._:-]+$/.test(s) ||
    Buffer.byteLength(s) > 128
  )
    fail(code, what);
}
function int(x, lo, hi, code, what = "integer") {
  if (!Number.isSafeInteger(x) || Object.is(x, -0) || x < lo || x > hi)
    fail(code, what);
}
/** 1.x §4.5. Returns ms, or null. */
export function tsMs(s) {
  const m =
    typeof s === "string" &&
    /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)\.(\d{3})Z$/.exec(s);
  if (!m) return null;
  const [Y, Mo, D, h, mi, se, ms] = m.slice(1).map(Number);
  if (Y < 2000 || Y > 9999 || Mo < 1 || Mo > 12) return null;
  if (h > 23 || mi > 59 || se > 59) return null;
  if (D < 1 || D > new Date(Date.UTC(Y, Mo, 0)).getUTCDate()) return null;
  const t = Date.UTC(Y, Mo - 1, D, h, mi, se, ms);
  return new Date(t).toISOString() === s ? t : null;
}
function ts(s, code, what = "timestamp") {
  if (tsMs(s) === null) fail(code, what);
}
function readClock(now) {
  const d = now();
  const iso = d instanceof Date ? d.toISOString() : null;
  if (tsMs(iso) === null) fail(IN, "clock");
  return tsMs(iso);
}
const parseJson = (raw, code) => {
  try {
    return JSON.parse(raw);
  } catch {
    return fail(code, "JSON syntax");
  }
};
/** SPEC-2.0 §3 "String input": wire text over MAX_WIRE_BYTES UTF-16 code units is refused before JSON.parse. */
const parseWireText = (raw) => {
  if (raw.length > MAX_WIRE_BYTES) fail(IN, "text over MAX_WIRE_BYTES");
  return parseJson(raw, IN);
};

// ── Padding (1.x §7.5) ───────────────────────────────────────────────────────
export function pad(p) {
  if (p.length > MAX_PLAINTEXT_BYTES) fail("E2EE_PLAINTEXT_TOO_LARGE");
  const B = BUCKETS.find((b) => b >= 4 + p.length);
  return cat(u32(p.length), p, Buffer.alloc(B - 4 - p.length));
}
export function unpad(b) {
  if (b.length < 4) fail("E2EE_INVALID_PADDING");
  const len = b.readUInt32BE(0);
  if (len > b.length - 4 || BUCKETS.find((x) => x >= 4 + len) !== b.length)
    fail("E2EE_INVALID_PADDING");
  if (b.subarray(4 + len).some((x) => x !== 0)) fail("E2EE_INVALID_PADDING");
  return b.subarray(4, 4 + len);
}

// ── Wire structs (SPEC-2.0 §3, §5.2, §6.1, §7.3; 1.x §4.7) ───────────────────
function checkHandshake(h, code) {
  shape(
    h,
    ["v", "initiatorBoxPk", "initiatorEphPk", "prekeyId", "kemCt", "pskTag"],
    [],
    code,
  );
  xKey(h.initiatorBoxPk, code, "initiatorBoxPk");
  xKey(h.initiatorEphPk, code, "initiatorEphPk");
  int(h.prekeyId, 1, MAX_INT, code, "prekeyId");
  fixed(h.kemCt, KEM_CT, code, "kemCt");
  fixed(h.pskTag, 32, code, "pskTag");
}
function checkAd(ad, code) {
  shape(
    ad,
    ["conversationId", "senderDeviceId", "recipientDeviceId"],
    [],
    code,
  );
  id(ad.conversationId, code);
  id(ad.senderDeviceId, code);
  id(ad.recipientDeviceId, code);
}

export function parseMessage(raw) {
  const m = typeof raw === "string" ? parseWireText(raw) : raw;
  if (!isPlain(m)) fail(IN, "not an object");
  if (m.v !== 3) fail("E2EE_UNSUPPORTED_VERSION");
  if (has(m, "handshake") && isPlain(m.handshake) && m.handshake.v !== 3)
    fail("E2EE_UNSUPPORTED_VERSION");
  if (has(m, "suite") && m.suite !== SUITE) fail("E2EE_UNSUPPORTED_SUITE");
  shape(
    m,
    ["v", "suite", "header", "nonce", "ciphertext", "ad"],
    ["handshake"],
    IN,
  );
  shape(m.header, ["dh", "pn", "n"], [], IN);
  xKey(m.header.dh, IN, "header.dh");
  int(m.header.pn, 0, MAX_INT, IN, "pn");
  int(m.header.n, 0, MAX_INT - 1, IN, "n");
  fixed(m.nonce, 12, IN, "nonce");
  const B = BUCKETS.find(
    (b) =>
      typeof m.ciphertext === "string" &&
      m.ciphertext.length === Math.ceil((4 * (b + 16)) / 3),
  );
  if (B === undefined) fail(IN, "ciphertext length");
  fixed(m.ciphertext, B + 16, IN, "ciphertext");
  checkAd(m.ad, IN);
  if (has(m, "handshake")) checkHandshake(m.handshake, IN);
  if (jcs(m).length > MAX_WIRE_BYTES) fail(IN, "MAX_WIRE_BYTES");
  return m;
}

export function parseBundle(raw) {
  const b = typeof raw === "string" ? parseWireText(raw) : raw;
  if (!isPlain(b)) fail(IN, "not an object");
  if (b.v !== 3) fail("E2EE_UNSUPPORTED_VERSION");
  if (has(b, "suite") && b.suite !== SUITE) fail("E2EE_UNSUPPORTED_SUITE");
  shape(
    b,
    ["v", "suite", "deviceId", "boxPk", "prekeyId", "prekeyPk", "kemEk"],
    [],
    IN,
  );
  id(b.deviceId, IN);
  xKey(b.boxPk, IN, "boxPk");
  int(b.prekeyId, 1, MAX_INT, IN, "prekeyId");
  xKey(b.prekeyPk, IN, "prekeyPk");
  const ek = fixed(b.kemEk, KEM_EK, IN, "kemEk");
  if (!kemEkValid(ek)) fail("E2EE_INVALID_KEY", "kemEk modulus");
  return b;
}

// ── Key structs (SPEC-2.0 §5.1; state rules) ────────────────────────────────
function parseIdentity(d) {
  if (!isPlain(d)) fail(ST, "identity");
  if (d.v !== 3) fail("E2EE_UNSUPPORTED_VERSION");
  shape(d, ["v", "deviceId", "boxPk", "boxSk"], [], ST);
  id(d.deviceId, ST);
  const pk = xKey(d.boxPk, ST, "boxPk");
  if (!xPub(fixed(d.boxSk, 32, ST, "boxSk")).equals(pk))
    fail(ST, "boxPk ≠ X25519(boxSk)");
  return d;
}
function parsePrekey(p) {
  if (!isPlain(p)) fail(ST, "prekey");
  if (p.v !== 3) fail("E2EE_UNSUPPORTED_VERSION");
  shape(
    p,
    [
      "v",
      "conversationId",
      "prekeyId",
      "pk",
      "sk",
      "kemSeed",
      "psk",
      "createdAt",
    ],
    [],
    ST,
  );
  id(p.conversationId, ST, "conversationId");
  int(p.prekeyId, 1, MAX_INT, ST, "prekeyId");
  xKey(p.pk, ST, "pk");
  fixed(p.sk, 32, ST, "sk");
  fixed(p.kemSeed, 64, ST, "kemSeed");
  fixed(p.psk, 32, ST, "psk");
  ts(p.createdAt, ST);
  return p;
}

export function generateIdentity(deviceId, { rng }) {
  id(deviceId, IN);
  const seed = rng(32, "seed");
  return { v: 3, deviceId, boxPk: b64u(xPub(seed)), boxSk: b64u(seed) };
}
/** SPEC-2.0 §5.1: conversationId, then prekeyId, are validated before any draw. */
export function generatePrekey({ conversationId, prekeyId }, { rng, now }) {
  const t = readClock(now);
  id(conversationId, IN, "conversationId");
  int(prekeyId, 1, MAX_INT, IN, "prekeyId");
  const seed = rng(32, "seed");
  const kemSeed = rng(64, "kem-seed");
  const psk = rng(32, "psk");
  if (seed.equals(psk) || kemSeed.subarray(0, 32).equals(kemSeed.subarray(32)))
    fail("E2EE_RNG_UNAVAILABLE");
  return {
    v: 3,
    conversationId,
    prekeyId,
    pk: b64u(xPub(seed)),
    sk: b64u(seed),
    kemSeed: b64u(kemSeed),
    psk: b64u(psk),
    createdAt: new Date(t).toISOString(),
  };
}
export function buildBundle({ device, prekey }) {
  const d = parseIdentity(device);
  const p = parsePrekey(prekey);
  return {
    v: 3,
    suite: SUITE,
    deviceId: d.deviceId,
    boxPk: d.boxPk,
    prekeyId: p.prekeyId,
    prekeyPk: p.pk,
    kemEk: b64u(kemKeyGen(unb64u(p.kemSeed)).ek),
  };
}

// ── Invite (SPEC-2.0 §5.3) ──────────────────────────────────────────────────
export const commitmentPreimage = (conversationId, b) =>
  cat(
    L("invite"),
    lp(enc(conversationId)),
    lp(enc(b.deviceId)),
    unb64u(b.boxPk),
    u32(b.prekeyId),
    unb64u(b.prekeyPk),
    sha256(unb64u(b.kemEk)),
    lp(enc(b.suite)),
  );
export function createInvite({ conversationId, bundle, prekey }) {
  id(conversationId, IN);
  const b = parseBundle(bundle);
  const p = parsePrekey(prekey);
  if (p.conversationId !== conversationId)
    fail(IN, "prekey of another conversation");
  if (b.prekeyId !== p.prekeyId || b.prekeyPk !== p.pk)
    fail(IN, "bundle not built from prekey");
  if (!kemKeyGen(unb64u(p.kemSeed)).ek.equals(unb64u(b.kemEk)))
    fail(IN, "kemEk not from prekey");
  return {
    commitment: b64u(sha256(commitmentPreimage(conversationId, b))),
    psk: p.psk,
  };
}
export function verifyBundle({ conversationId, bundle, commitment }) {
  try {
    id(conversationId, IN);
    const b = parseBundle(bundle);
    const c = fixed(commitment, 32, IN, "commitment");
    return ctEq(sha256(commitmentPreimage(conversationId, b)), c);
  } catch (e) {
    if (e instanceof E2eeError) return false;
    throw e;
  }
}

// ── Handshake (SPEC-2.0 §6) ─────────────────────────────────────────────────
export const tagKey = (psk) => hkdf(zero32, psk, L("psk-tag"), 32);
export const pskTagInput = (conversationId, h) =>
  cat(
    lp(enc(conversationId)),
    unb64u(h.initiatorBoxPk),
    unb64u(h.initiatorEphPk),
    u32(h.prekeyId),
    sha256(unb64u(h.kemCt)),
  );
export const pskTag = (psk, conversationId, h) =>
  hmac(tagKey(psk), pskTagInput(conversationId, h));
/** §6.2 info. a, b: { deviceId, ik }; ids enter as UTF-8. */
export const x3dhInfo = (conv, a, b, prekeyId, spkB, kemEk, kemCt) =>
  cat(
    L("x3dh"),
    lp(enc(conv)),
    lp(enc(a.deviceId)),
    a.ik,
    lp(enc(b.deviceId)),
    b.ik,
    u32(prekeyId),
    spkB,
    sha256(kemEk),
    sha256(kemCt),
  );
export const x3dhIkm = (dh1, dh2, dh3, ss, psk) =>
  cat(Buffer.alloc(32, 0xff), dh1, dh2, dh3, ss, psk);
export const prekeyDigest = (prekeyId, prekeyPk, kemEk) =>
  sha256(u32(prekeyId), prekeyPk, sha256(kemEk));

// ── Double Ratchet KDFs and message key (SPEC-2.0 §7.1, §7.3) ───────────────
export function kdfRk(rk, dhOut) {
  const o = hkdf(rk, dhOut, L("rk"), 64);
  return [o.subarray(0, 32), o.subarray(32)];
}
export const kdfCk = (ck) => [
  hmac(ck, Buffer.from([2])),
  hmac(ck, Buffer.from([1])),
];
export const adHash = (ad, ikA, ikB) => sha256(jcs(ad), ikA, ikB);
export const mkPrime = (mk, ah) => hkdf(zero32, mk, cat(L("mk"), ah), 32);
export const aadOf = (m) =>
  jcs({
    v: m.v,
    suite: m.suite,
    ad: m.ad,
    header: m.header,
    handshake: m.handshake,
  });
/** IK_A ‖ IK_B: initiator box key first (SPEC-2.0 §7.3). */
const iks = (S) =>
  S.role === "initiator"
    ? [unb64u(S.selfBoxPk), unb64u(S.peerBoxPk)]
    : [unb64u(S.peerBoxPk), unb64u(S.selfBoxPk)];

// ── Session state (SPEC-2.0 §9) ─────────────────────────────────────────────
const STATE_REQ = [
  "v",
  "suite",
  "role",
  "conversationId",
  "selfDeviceId",
  "peerDeviceId",
  "selfBoxPk",
  "peerBoxPk",
  "responderPrekeyDigest",
  "founding",
  "rk",
  "dhs",
  "ns",
  "nr",
  "pn",
  "prevRemoteDh",
  "skipped",
  "createdAt",
];
const STATE_OPT = ["pending", "dhr", "cks", "ckr", "pendingPrekeyDelete"];

/** parseState with §9.2 invariants. `candidate: true` is the decrypt-only exception (§9.2). */
export function parseState(raw, { candidate = false } = {}) {
  const S = typeof raw === "string" ? parseJson(raw, ST) : raw;
  if (!isPlain(S)) fail(ST, "not an object");
  if (S.v !== 3) fail("E2EE_UNSUPPORTED_VERSION");
  if (has(S, "founding") && isPlain(S.founding) && S.founding.v !== 3)
    fail("E2EE_UNSUPPORTED_VERSION");
  shape(S, STATE_REQ, STATE_OPT, ST);
  if (S.suite !== SUITE) fail(ST, "suite");
  if (S.role !== "initiator" && S.role !== "responder") fail(ST, "role");
  id(S.conversationId, ST);
  id(S.selfDeviceId, ST);
  id(S.peerDeviceId, ST);
  xKey(S.selfBoxPk, ST, "selfBoxPk");
  xKey(S.peerBoxPk, ST, "peerBoxPk");
  fixed(S.responderPrekeyDigest, 32, ST, "responderPrekeyDigest");
  checkHandshake(S.founding, ST);
  if (has(S, "pending")) {
    shape(S.pending, ["createdAt"], [], ST);
    ts(S.pending.createdAt, ST);
  }
  fixed(S.rk, 32, ST, "rk");
  shape(S.dhs, ["pk", "sk"], [], ST);
  const dhsPk = xKey(S.dhs.pk, ST, "dhs.pk");
  const dhsSk = fixed(S.dhs.sk, 32, ST, "dhs.sk");
  if (has(S, "dhr")) xKey(S.dhr, ST, "dhr");
  if (has(S, "cks")) fixed(S.cks, 32, ST, "cks");
  if (has(S, "ckr")) fixed(S.ckr, 32, ST, "ckr");
  for (const k of ["ns", "nr", "pn"]) int(S[k], 0, MAX_INT, ST, k);
  if (
    !Array.isArray(S.prevRemoteDh) ||
    S.prevRemoteDh.length > MAX_PREV_REMOTE_DH
  )
    fail(ST, "prevRemoteDh");
  S.prevRemoteDh.forEach((k) => xKey(k, ST, "prevRemoteDh"));
  if (!Array.isArray(S.skipped) || S.skipped.length > MAX_SKIPPED_KEYS)
    fail(ST, "skipped");
  let total = 0;
  let prevDh = null;
  for (const g of S.skipped) {
    shape(g, ["dh", "keys"], [], ST);
    const dh = xKey(g.dh, ST, "skipped.dh");
    if (prevDh && Buffer.compare(prevDh, dh) >= 0) fail(ST, "skipped order");
    prevDh = dh;
    if (!Array.isArray(g.keys) || g.keys.length > MAX_SKIPPED_KEYS)
      fail(ST, "skipped.keys");
    if (g.keys.length === 0) fail(ST, "empty skipped group");
    total += g.keys.length;
    let prevN = -1;
    for (const k of g.keys) {
      if (!Array.isArray(k) || k.length !== 3) fail(ST, "skipped key");
      int(k[0], 0, MAX_INT, ST, "skipped n");
      if (k[0] <= prevN) fail(ST, "skipped n order");
      prevN = k[0];
      fixed(k[1], 32, ST, "skipped mk");
      ts(k[2], ST);
    }
  }
  if (total > MAX_SKIPPED_KEYS) fail(ST, "skipped total");
  if (has(S, "pendingPrekeyDelete"))
    int(S.pendingPrekeyDelete, 1, MAX_INT, ST, "pendingPrekeyDelete");
  ts(S.createdAt, ST);
  // §9.2 invariants
  const ini = S.role === "initiator";
  if (S.founding.initiatorBoxPk !== (ini ? S.selfBoxPk : S.peerBoxPk))
    fail(ST, "founding.initiatorBoxPk");
  if (S.selfBoxPk === S.peerBoxPk) fail(ST, "selfBoxPk = peerBoxPk");
  if (has(S, "pending") && !ini) fail(ST, "pending on a responder");
  if (has(S, "pendingPrekeyDelete") && ini)
    fail(ST, "pendingPrekeyDelete on an initiator");
  if (!xPub(dhsSk).equals(dhsPk)) fail(ST, "dhs.pk ≠ X25519(dhs.sk)");
  if (ini && !has(S, "cks")) fail(ST, "initiator without cks");
  const isCandidate =
    !ini && !has(S, "dhr") && !has(S, "cks") && !has(S, "ckr");
  if (!ini && !(candidate && isCandidate))
    for (const k of ["dhr", "cks", "ckr"])
      if (!has(S, k)) fail(ST, `responder without ${k}`);
  if (has(S, "ckr") && !has(S, "dhr")) fail(ST, "ckr without dhr");
  return S;
}
export const serializeState = (state) => jcsText(parseState(state));

/** §9.3 steps 1-2: re-stamp future stamps, drop expired skipped keys, then the oldest over the cap. */
function upkeep(S, nowMs) {
  const iso = new Date(nowMs).toISOString();
  const fix = (s) => (tsMs(s) > nowMs + FUTURE_STAMP_TOLERANCE_MS ? iso : s);
  S.createdAt = fix(S.createdAt);
  if (S.pending) S.pending = { createdAt: fix(S.pending.createdAt) };
  let keys = S.skipped.flatMap((g) =>
    g.keys.map(([n, mk, at]) => ({ dh: g.dh, n, mk, at: fix(at) })),
  );
  keys = keys.filter((k) => nowMs - tsMs(k.at) <= SKIPPED_KEY_TTL_MS);
  const byDhN = (a, b) =>
    Buffer.compare(unb64u(a.dh), unb64u(b.dh)) || a.n - b.n;
  if (keys.length > MAX_SKIPPED_KEYS) {
    keys.sort((a, b) => tsMs(a.at) - tsMs(b.at) || byDhN(a, b));
    keys = keys.slice(keys.length - MAX_SKIPPED_KEYS);
  }
  keys.sort(byDhN);
  S.skipped = [];
  for (const k of keys) {
    const last = S.skipped.at(-1);
    const entry = [k.n, k.mk, k.at];
    if (last?.dh === k.dh) last.keys.push(entry);
    else S.skipped.push({ dh: k.dh, keys: [entry] });
  }
}

// ── initiateSession (SPEC-2.0 §6.3) ─────────────────────────────────────────
/** `encaps(kemEk, m)` returns `{ kemCt, SS }` for FIPS 203 Encaps_internal(kemEk, m). */
export function initiateSession(
  { conversationId, self, peerBundle, commitment, psk },
  { rng, now, encaps },
) {
  const t = readClock(now);
  id(conversationId, IN);
  const me = parseIdentity(self);
  fixed(commitment, 32, IN, "commitment");
  const pskB = fixed(psk, 32, IN, "psk");
  const b = parseBundle(peerBundle);
  if (!verifyBundle({ conversationId, bundle: b, commitment }))
    fail("E2EE_IDENTITY_MISMATCH");
  if (b.boxPk === me.boxPk) fail(IN, "reflection");
  const ek = rng(32, "ek");
  const m = rng(32, "encaps");
  const dhs = rng(32, "dhs");
  if (ek.equals(dhs)) fail("E2EE_RNG_UNAVAILABLE");
  const kemEk = unb64u(b.kemEk);
  const { kemCt, SS } = encaps(kemEk, m);
  const ikA = unb64u(me.boxPk);
  const ikB = unb64u(b.boxPk);
  const spkB = unb64u(b.prekeyPk);
  const DH1 = xDh(unb64u(me.boxSk), spkB);
  const DH2 = xDh(ek, ikB);
  const DH3 = xDh(ek, spkB);
  const ikm = x3dhIkm(DH1, DH2, DH3, SS, pskB);
  const info = x3dhInfo(
    conversationId,
    { deviceId: me.deviceId, ik: ikA },
    { deviceId: b.deviceId, ik: ikB },
    b.prekeyId,
    spkB,
    kemEk,
    kemCt,
  );
  const SK = hkdf(zero32, ikm, info, 32);
  const founding = {
    v: 3,
    initiatorBoxPk: me.boxPk,
    initiatorEphPk: b64u(xPub(ek)),
    prekeyId: b.prekeyId,
    kemCt: b64u(kemCt),
  };
  const tIn = pskTagInput(conversationId, founding);
  founding.pskTag = b64u(hmac(tagKey(pskB), tIn));
  const dhOut = xDh(dhs, spkB);
  const [rk, cks] = kdfRk(SK, dhOut);
  const iso = new Date(t).toISOString();
  const state = {
    v: 3,
    suite: SUITE,
    role: "initiator",
    conversationId,
    selfDeviceId: me.deviceId,
    peerDeviceId: b.deviceId,
    selfBoxPk: me.boxPk,
    peerBoxPk: b.boxPk,
    responderPrekeyDigest: b64u(prekeyDigest(b.prekeyId, spkB, kemEk)),
    founding,
    pending: { createdAt: iso },
    rk: b64u(rk),
    dhs: { pk: b64u(xPub(dhs)), sk: b64u(dhs) },
    dhr: b.prekeyPk,
    cks: b64u(cks),
    ns: 0,
    nr: 0,
    pn: 0,
    prevRemoteDh: [],
    skipped: [],
    createdAt: iso,
  };
  upkeep(state, t);
  return {
    state,
    trace: {
      ek,
      ekPk: xPub(ek),
      encapsM: m,
      dhs,
      dhsPk: xPub(dhs),
      DH1,
      DH2,
      DH3,
      kemCt,
      SS,
      ikm,
      info,
      SK,
      tagKey: tagKey(pskB),
      pskTagInput: tIn,
      pskTag: unb64u(founding.pskTag),
      initiatorRatchet: { dhOut, rk, cks },
    },
  };
}

// ── acceptSession (SPEC-2.0 §6.4) ───────────────────────────────────────────
export function acceptSession(
  { conversationId, self, message, lookupPrekey },
  { now },
) {
  const t = readClock(now);
  id(conversationId, IN);
  const me = parseIdentity(self);
  if (typeof lookupPrekey !== "function") fail(IN, "lookupPrekey");
  const m = parseMessage(message); // 1
  const h = m.handshake;
  if (!h) fail("E2EE_HANDSHAKE_REQUIRED");
  if (
    m.ad.conversationId !== conversationId ||
    m.ad.recipientDeviceId !== me.deviceId
  )
    fail("E2EE_AD_MISMATCH"); // 2
  if (h.initiatorBoxPk === me.boxPk) fail(IN, "reflection"); // 3
  const raw = lookupPrekey(h.prekeyId); // 4
  if (raw === undefined || raw === null) fail("E2EE_PREKEY_UNKNOWN");
  const p = parsePrekey(raw);
  const spkSk = unb64u(p.sk);
  if (p.prekeyId !== h.prekeyId || !xPub(spkSk).equals(unb64u(p.pk)))
    fail(ST, "prekey does not match");
  if (p.conversationId !== conversationId)
    fail("E2EE_PREKEY_UNKNOWN", "prekey of another conversation");
  const pskB = unb64u(p.psk); // 5
  if (!ctEq(pskTag(pskB, conversationId, h), unb64u(h.pskTag)))
    fail("E2EE_DECRYPT_FAILED", "pskTag");
  const { ek: kemEk, dk } = kemKeyGen(unb64u(p.kemSeed)); // 6
  const kemCt = unb64u(h.kemCt);
  const SS = kemDecaps(dk, kemCt);
  const ikA = unb64u(h.initiatorBoxPk);
  const ekA = unb64u(h.initiatorEphPk);
  const spkB = unb64u(p.pk);
  const DH1 = xDh(spkSk, ikA);
  const DH2 = xDh(unb64u(me.boxSk), ekA);
  const DH3 = xDh(spkSk, ekA);
  const info = x3dhInfo(
    conversationId,
    { deviceId: m.ad.senderDeviceId, ik: ikA },
    { deviceId: me.deviceId, ik: unb64u(me.boxPk) },
    h.prekeyId,
    spkB,
    kemEk,
    kemCt,
  );
  const SK = hkdf(zero32, x3dhIkm(DH1, DH2, DH3, SS, pskB), info, 32);
  const iso = new Date(t).toISOString();
  const state = {
    v: 3,
    suite: SUITE,
    role: "responder",
    conversationId,
    selfDeviceId: me.deviceId,
    peerDeviceId: m.ad.senderDeviceId,
    selfBoxPk: me.boxPk,
    peerBoxPk: h.initiatorBoxPk,
    responderPrekeyDigest: b64u(prekeyDigest(h.prekeyId, spkB, kemEk)),
    founding: structuredClone(h),
    rk: b64u(SK),
    dhs: { pk: p.pk, sk: p.sk },
    ns: 0,
    nr: 0,
    pn: 0,
    prevRemoteDh: [],
    skipped: [],
    pendingPrekeyDelete: h.prekeyId,
    createdAt: iso,
  };
  return { state, trace: { SS, SK, DH1, DH2, DH3, info } };
}

// ── encrypt (SPEC-2.0 §7.6, 1.x §7.6) ───────────────────────────────────────
const adMatches = (ad, S, sender, recipient) => {
  try {
    return (
      jcsText(ad) ===
      jcsText({
        conversationId: S.conversationId,
        senderDeviceId: sender,
        recipientDeviceId: recipient,
      })
    );
  } catch {
    return false;
  }
};
export function encrypt({ state, plaintext, ad }, { rng, now }) {
  const t = readClock(now);
  const S = structuredClone(parseState(state));
  if (!(plaintext instanceof Uint8Array)) fail(IN, "plaintext");
  if (plaintext.length > MAX_PLAINTEXT_BYTES) fail("E2EE_PLAINTEXT_TOO_LARGE");
  if (!isPlain(ad) || !adMatches(ad, S, S.selfDeviceId, S.peerDeviceId))
    fail("E2EE_AD_MISMATCH");
  if (!S.cks) fail(ST, "no sending chain");
  if (S.ns === MAX_INT) fail(ST, "Ns at MAX_INT");
  const [cks, mk] = kdfCk(unb64u(S.cks));
  S.cks = b64u(cks);
  const header = { dh: S.dhs.pk, pn: S.pn, n: S.ns };
  S.ns += 1;
  const nonce = rng(12, "nonce");
  const m = { v: 3, suite: SUITE, header, nonce: b64u(nonce), ad: { ...ad } };
  if (S.pending) m.handshake = structuredClone(S.founding);
  const ah = adHash(m.ad, ...iks(S));
  const key = mkPrime(mk, ah);
  m.ciphertext = b64u(seal(key, nonce, pad(plaintext), aadOf(m)));
  upkeep(S, t);
  return { state: S, message: m, trace: { mk, adHash: ah, messageKey: key } };
}

// ── decrypt (SPEC-2.0 §7.7, 1.x §7.6 step 5) ────────────────────────────────
export function decrypt({ state, message, expectedAd }, { rng, now }) {
  const t = readClock(now);
  const iso = new Date(t).toISOString();
  const S = structuredClone(parseState(state, { candidate: true }));
  const m = parseMessage(message); // 1
  if (
    !isPlain(expectedAd) ||
    !adMatches(m.ad, S, S.peerDeviceId, S.selfDeviceId) ||
    jcsText(m.ad) !== jcsText(expectedAd)
  )
    fail("E2EE_AD_MISMATCH"); // 2
  if (m.handshake) {
    if (S.role === "initiator") fail(IN, "handshake sent to an initiator"); // 3
    if (jcsText(m.handshake) !== jcsText(S.founding))
      fail("E2EE_SESSION_EXISTS");
  }
  const { dh, n, pn } = m.header; // 4; canonical b64u, so text equality is byte equality
  const trace = {};
  const store = (dhKey, k, mkB) => {
    let g = S.skipped.find((x) => x.dh === dhKey);
    if (!g) S.skipped.push((g = { dh: dhKey, keys: [] }));
    g.keys.push([k, b64u(mkB), iso]);
  };
  const skip = (until) => {
    if (until - S.nr > MAX_SKIP) fail("E2EE_SKIP_TOO_LARGE");
    if (S.ckr === undefined) return;
    while (S.nr < until) {
      const [ck, k] = kdfCk(unb64u(S.ckr));
      store(S.dhr, S.nr, k);
      S.ckr = b64u(ck);
      S.nr += 1;
    }
  };
  if (dh === S.dhr && S.ckr === undefined) fail("E2EE_DECRYPT_FAILED", "5.0");
  const group = S.skipped.find((x) => x.dh === dh);
  const hit = group?.keys.find((k) => k[0] === n);
  let mk;
  if (hit) {
    mk = unb64u(hit[1]); // 5.1
    group.keys = group.keys.filter((k) => k !== hit);
  } else {
    if (dh === S.dhr && n < S.nr) fail("E2EE_DUPLICATE_MESSAGE"); // 5.2
    if (S.prevRemoteDh.includes(dh) || (dh !== S.dhr && group))
      fail("E2EE_DUPLICATE_MESSAGE"); // 5.3
    if (dh !== S.dhr) {
      // 5.4, changed by SPEC-2.0 §7.7 step 4: a pn gap over MAX_SKIP abandons the old chain's keys.
      if (pn - S.nr <= MAX_SKIP) skip(pn);
      if (S.dhr !== undefined)
        S.prevRemoteDh = [...S.prevRemoteDh, S.dhr].slice(-MAX_PREV_REMOTE_DH);
      S.pn = S.ns;
      S.ns = 0;
      S.nr = 0;
      S.dhr = dh;
      const dhOut1 = xDh(unb64u(S.dhs.sk), unb64u(dh));
      const [rk1, ckr] = kdfRk(unb64u(S.rk), dhOut1);
      const sk = rng(32, "dhs");
      S.dhs = { pk: b64u(xPub(sk)), sk: b64u(sk) };
      const dhOut2 = xDh(sk, unb64u(dh));
      const [rk, cks] = kdfRk(rk1, dhOut2);
      S.rk = b64u(rk);
      S.ckr = b64u(ckr);
      S.cks = b64u(cks);
      trace.ratchet = { dhOut1, rk1, ckr, dhOut2, rk, cks };
    }
    skip(n); // 5.5
    const [ck, k] = kdfCk(unb64u(S.ckr));
    S.ckr = b64u(ck);
    S.nr += 1;
    mk = k;
  }
  const key = mkPrime(mk, adHash(m.ad, ...iks(S)));
  const padded = open(key, unb64u(m.nonce), unb64u(m.ciphertext), aadOf(m));
  if (!padded) fail("E2EE_DECRYPT_FAILED", "AEAD");
  const plaintext = unpad(padded);
  S.skipped = S.skipped.filter((g) => g.keys.length > 0); // 6: commit
  delete S.pending;
  upkeep(S, t);
  return { state: S, plaintext, messageKey: b64u(key), trace };
}

// ── Safety numbers v2 (SPEC-2.0 §11, 1.x §12) ───────────────────────────────
export function fingerprintChain(key, stableId) {
  let h = sha512(u16(0), key, enc(stableId), key);
  for (let i = 1; i < FINGERPRINT_ITERATIONS; i++) h = sha512(h, key);
  return h;
}
export function digits30(fp) {
  let s = "";
  for (let i = 0; i < 6; i++) {
    let c = 0;
    for (let k = 0; k < 5; k++) c = c * 256 + fp[5 * i + k];
    s += String(c % 100000).padStart(5, "0");
  }
  return s;
}
export const foundingDigest = (founding) => sha256(jcs(founding));
/** §11. `bound` is SHA-256(JCS(founding)) for the initiator, responderPrekeyDigest for the responder. */
export const idDigest = (role, deviceId, boxPk, bound) =>
  role === "initiator"
    ? sha256(L("fp-id"), [1], lp(enc(deviceId)), boxPk, bound)
    : sha256(L("fp-id"), [2], lp(enc(deviceId)), boxPk, bound);
export function safetyNumber(state) {
  const S = parseState(state);
  const bound = {
    initiator: foundingDigest(S.founding),
    responder: unb64u(S.responderPrekeyDigest),
  };
  const peerRole = S.role === "initiator" ? "responder" : "initiator";
  const fp = (role, dev, pk) =>
    fingerprintChain(
      idDigest(role, dev, unb64u(pk), bound[role]),
      dev,
    ).subarray(0, 32);
  const local = fp(S.role, S.selfDeviceId, S.selfBoxPk);
  const remote = fp(peerRole, S.peerDeviceId, S.peerBoxPk);
  const [a, b] = [digits30(local), digits30(remote)];
  const digits = a < b ? a + b : b + a;
  return {
    digits,
    groups: digits.match(/.{5}/g),
    qrPayload: cat(u16(SAFETY_NUMBER_VERSION), local, remote),
  };
}
export function verifySafetyNumberPayload(local, scanned) {
  try {
    const q = local?.qrPayload;
    if (!(q instanceof Uint8Array) || !(scanned instanceof Uint8Array))
      return false;
    if (q.length !== 66 || scanned.length !== 66) return false;
    const ver = (x) => (x[0] << 8) | x[1];
    if (
      ver(q) !== SAFETY_NUMBER_VERSION ||
      ver(scanned) !== SAFETY_NUMBER_VERSION
    )
      return false;
    const [Q, S] = [Buffer.from(q), Buffer.from(scanned)];
    if (Q.equals(S)) return false;
    const x = crypto.timingSafeEqual(S.subarray(2, 34), Q.subarray(34, 66));
    const y = crypto.timingSafeEqual(S.subarray(34, 66), Q.subarray(2, 34));
    return x && y;
  } catch {
    return false;
  }
}

// ── Report disclosure (SPEC-2.0 §12, 1.x §14) ───────────────────────────────
export function verifyReportDisclosureItem(item) {
  try {
    shape(item, ["envelopeId", "message", "messageKey", "plaintext"], [], IN);
    id(item.envelopeId, IN);
    if (typeof item.plaintext !== "string") return false;
    const m = parseMessage(item.message);
    const key = fixed(item.messageKey, 32, IN, "messageKey");
    const padded = open(key, unb64u(m.nonce), unb64u(m.ciphertext), aadOf(m));
    if (!padded) return false;
    return ctEq(unpad(padded), enc(item.plaintext));
  } catch (e) {
    if (e instanceof E2eeError) return false;
    throw e;
  }
}
