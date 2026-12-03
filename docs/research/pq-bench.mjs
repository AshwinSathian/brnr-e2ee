// Benchmark for the post-quantum plan (docs/research/post-quantum.md, "Measurements").
// Times noble ML-KEM-768/1024, X25519, Ed25519 and brnr-e2ee 1.x session operations.
// @noble/post-quantum is not a dependency yet: run with
//   npm run build && npm i --no-save @noble/post-quantum@0.7.1
//   node docs/research/pq-bench.mjs              # with JIT (PC browsers)
//   N=5 node --jitless docs/research/pq-bench.mjs # interpreter only, a rough stand-in for Hermes
// The device check (plan step 0) must run the ML-KEM and X25519 parts in a Hermes release build.
import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { x25519, ed25519 } from "@noble/curves/ed25519.js";
import { randomBytes } from "node:crypto";
const lib = await import(new URL("../../dist/index.js", import.meta.url).href);
const N = Number(process.env.N ?? 20);
function t(name, fn) {
  fn();
  const s = performance.now();
  for (let i = 0; i < N; i++) fn();
  console.log(name.padEnd(28), ((performance.now() - s) / N).toFixed(2), "ms");
}
for (const [nm, k] of [
  ["ml_kem768", ml_kem768],
  ["ml_kem1024", ml_kem1024],
]) {
  const seed = randomBytes(64);
  const { publicKey, secretKey } = k.keygen(seed);
  const { cipherText } = k.encapsulate(publicKey);
  t(nm + " keygen", () => k.keygen(seed));
  t(nm + " encaps", () => k.encapsulate(publicKey));
  t(nm + " decaps", () => k.decapsulate(cipherText, secretKey));
}
const sk = randomBytes(32),
  pk = x25519.getPublicKey(randomBytes(32));
t("x25519 getPublicKey", () => x25519.getPublicKey(sk));
t("x25519 dh", () => x25519.getSharedSecret(sk, pk));
const esk = randomBytes(32),
  m = randomBytes(200),
  sig = ed25519.sign(m, esk),
  epk = ed25519.getPublicKey(esk);
t("ed25519 sign", () => ed25519.sign(m, esk));
t("ed25519 verify", () => ed25519.verify(sig, m, epk));
// library flow
const e = lib.createE2ee();
const conv = "c1";
const alice = e.generateDeviceIdentity("a");
const bob = e.generateDeviceIdentity("b");
const spk = e.generateSignedPrekey(bob, 1);
const bundle = e.buildDeviceBundle({ device: bob, spk });
const adA = {
  conversationId: conv,
  senderDeviceId: "a",
  recipientDeviceId: "b",
  suite: lib.SUITES[0],
  v: 2,
};
const adB = {
  conversationId: conv,
  senderDeviceId: "b",
  recipientDeviceId: "a",
  suite: lib.SUITES[0],
  v: 2,
};
let sA = e.initiateSession({
  conversationId: conv,
  self: alice,
  peerBundle: bundle,
});
let r = e.encrypt({ state: sA, plaintext: new Uint8Array(40), ad: adA });
sA = r.state;
const cand = e.acceptSession({
  conversationId: conv,
  self: bob,
  expectedPeerBoxPk: alice.boxPk,
  expectedPeerSignPk: alice.signPk,
  message: r.message,
  lookupSpk: () => spk,
  lookupOtp: () => undefined,
  seenHandshake: () => false,
});
let sB = e.decrypt({ state: cand, message: r.message, expectedAd: adA }).state;
t("lib initiateSession", () =>
  e.initiateSession({ conversationId: conv, self: alice, peerBundle: bundle }),
);
t("lib encrypt (same chain)", () =>
  e.encrypt({ state: sB, plaintext: new Uint8Array(40), ad: adB }),
);
// ping-pong: decrypt with DH ratchet
let s1 = sA,
  s2 = sB;
const rt = () => {
  const a = e.encrypt({ state: s2, plaintext: new Uint8Array(40), ad: adB });
  s2 = a.state;
  const d = e.decrypt({ state: s1, message: a.message, expectedAd: adB });
  s1 = d.state;
  const b = e.encrypt({ state: s1, plaintext: new Uint8Array(40), ad: adA });
  s1 = b.state;
  s2 = e.decrypt({ state: s2, message: b.message, expectedAd: adA }).state;
};
t("lib round trip (2 enc+2 dec)", rt);
const ser = e.serializeState(s1);
t("lib parseState", () => e.parseState(ser));
t("lib serializeState", () => e.serializeState(s1));
