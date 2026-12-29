// Known vulnerabilities in package-lock.json, from osv-scanner.
//
//   node scripts/osv-gate.mjs               any finding fails
//   node scripts/osv-gate.mjs --base <ref>  for a change: fails on a finding that <ref> doesn't
//                                           have, on every finding in a package that users of
//                                           the library install, and on known malware
//
// What the second form lets through is printed. .github/workflows/advisories.yml runs the
// first form every day and a release runs it before it publishes.
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

const args = process.argv.slice(2);
const base = args[0] === "--base" ? args[1] : undefined;
if (args.length !== 0 && !(args.length === 2 && base && !base.startsWith("-")))
  throw new Error("usage: osv-gate.mjs [--base <ref>]");

/** One entry per advisory and package version in a lockfile. */
function scan(lockfile) {
  const run = spawnSync(
    "osv-scanner",
    [
      "scan",
      "source",
      "--format=json",
      `--lockfile=${lockfile}`,
      "--config=osv-scanner.toml",
    ],
    { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
  );
  if (run.error)
    throw new Error(`osv-scanner did not start: ${run.error.message}`);
  // 0: nothing found, 1: something found. Anything else is a scan that didn't happen.
  if (run.status !== 0 && run.status !== 1)
    throw new Error(`osv-scanner failed (${run.status}):\n${run.stderr}`);
  const found = JSON.parse(run.stdout).results.flatMap((r) =>
    r.packages.flatMap((p) =>
      p.vulnerabilities.map((v) => ({
        id: v.id,
        name: p.package.name,
        version: p.package.version,
        // OSV's own malware ids, and GitHub's advisories for a package with malicious code in it.
        malware:
          v.id.startsWith("MAL-") ||
          (v.aliases ?? []).some((a) => a.startsWith("MAL-")) ||
          (v.database_specific?.cwe_ids ?? []).includes("CWE-506"),
      })),
    ),
  );
  if (run.status === 1 && found.length === 0)
    throw new Error("osv-scanner reports findings but lists none");
  return found;
}

/** name@version of everything npm would install for a user of the library. */
function runtimePackages(lockfile) {
  const { packages } = JSON.parse(readFileSync(lockfile, "utf8"));
  return new Set(
    Object.entries(packages)
      .filter(([path, p]) => path !== "" && p.dev !== true)
      .map(
        ([path, p]) =>
          `${p.name ?? path.split("node_modules/").at(-1)}@${p.version}`,
      ),
  );
}

const found = scan("package-lock.json");
const runtime = runtimePackages("package-lock.json");
const known = new Set();
if (base) {
  const dir = "reports/osv-gate"; // ignored by git; osv-scanner reads nothing in node_modules
  mkdirSync(dir, { recursive: true });
  const old = execFileSync("git", ["show", `${base}:package-lock.json`], {
    maxBuffer: 64 * 1024 * 1024,
  });
  writeFileSync(`${dir}/package-lock.json`, old);
  for (const f of scan(`${dir}/package-lock.json`))
    known.add(`${f.id} ${f.name}`);
}

let failed = false;
for (const f of found) {
  let why;
  if (f.malware) why = "malware";
  else if (runtime.has(`${f.name}@${f.version}`)) why = "runtime dependency";
  else if (!base) why = "dev dependency";
  else if (!known.has(`${f.id} ${f.name}`)) why = "new in this change";
  if (why) failed = true;
  console.log(
    `${why ? "FAIL" : "warn"}  ${f.name}@${f.version}  https://osv.dev/${f.id}  (${why ?? `dev dependency, already in ${base}`})`,
  );
}
console.log(
  failed
    ? "osv-gate: update the packages marked FAIL (npm update <name> --ignore-scripts, or an override)"
    : "osv-gate: ok",
);
process.exitCode = failed ? 1 : 0;
