// SPEC-2.0 §19: regenerates every v3 vector in memory and compares it with vectors/v3/*.json byte for byte.
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { buildVectorsV3 } from "../../scripts/vectors-v3.js";

const REQUIRED = [
  "bundle-v3.json",
  "invite-v3.json",
  "x3dh-v3.json",
  "ratchet-linear-v3.json",
  "ratchet-skip-v3.json",
  "ratchet-interleaved-v3.json",
  "aead-ad-v3.json",
  "padding.json",
  "wire-size-v3.json",
  "fingerprint.json",
  "safety-number-v2.json",
  "report-v3.json",
  "state-schema-v3.json",
  "handshake-resend-v3.json",
  "jcs.json",
  "negative-v3.json",
];

it("vectors/v3/*.json: the §19 set, and each reproduces byte for byte", () => {
  const files = buildVectorsV3();
  expect(Object.keys(files).sort()).toEqual([...REQUIRED].sort());
  for (const [name, text] of Object.entries(files)) {
    let cur = "";
    try {
      cur = readFileSync(
        new URL(`../../vectors/v3/${name}`, import.meta.url),
        "utf8",
      );
    } catch {
      /* missing: fails below */
    }
    expect(text === cur, name).toBe(true);
  }
}, 300_000);
