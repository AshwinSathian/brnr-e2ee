// Writes vectors/v3/*.json, or with --check regenerates them in memory and compares byte for byte.
//   node --import ./scripts/ts-hooks.mjs scripts/gen-vectors-v3.ts [--check]
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { buildVectorsV3 } from "./vectors-v3.js";

const dir = new URL("../vectors/v3/", import.meta.url);
const check = process.argv.includes("--check");
const files = buildVectorsV3();
let bad = 0;
mkdirSync(dir, { recursive: true });
for (const [name, text] of Object.entries(files)) {
  const url = new URL(name, dir);
  if (check) {
    let cur = "";
    try {
      cur = readFileSync(url, "utf8");
    } catch {
      /* missing */
    }
    if (cur !== text) {
      console.error(`vectors v3: ${name} does not reproduce byte for byte`);
      bad++;
    }
  } else writeFileSync(url, text);
}
if (bad) process.exit(1);
console.log(
  `vectors v3: ${Object.keys(files).length} files ${check ? "reproduce byte for byte" : "written"}`,
);
