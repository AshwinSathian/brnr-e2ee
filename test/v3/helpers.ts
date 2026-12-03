// v3 test helpers: a deterministic E2ee (SPEC-2.0 §13 tape, personalisation "e2ee/v3/test") and small utilities.
import { createE2ee } from "../../src/v3/e2ee.js";
import type { E2ee } from "../../src/v3/types.js";
import { drbgRng, type TapeEntry } from "../../src/drbg.js";
import type { Rng } from "../../src/types.js";
import { testClock } from "../helpers.js";

export { expectCode, hex, readJson, testClock, toHex, T0 } from "../helpers.js";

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
