// scripts/osv-gate.mjs with a fake osv-scanner: which advisories stop a change, and which only
// get printed. The fake finds an advisory in each package that has a `vuln` field.
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const GATE = fileURLToPath(new URL("../scripts/osv-gate.mjs", import.meta.url));
const FAKE = `#!/usr/bin/env node
const { readFileSync } = require("node:fs");
const status = Number(process.env.FAKE_STATUS ?? -1);
if (status > 1) process.exit(status);
const file = process.argv.find((a) => a.startsWith("--lockfile=")).slice(11);
const packages = Object.entries(JSON.parse(readFileSync(file, "utf8")).packages)
  .filter(([, p]) => p.vuln)
  .map(([path, p]) => ({
    package: { name: path.slice(13), version: p.version },
    vulnerabilities: [{ id: p.vuln, database_specific: { cwe_ids: p.cwe } }],
  }));
console.log(JSON.stringify({ results: [{ packages }] }));
process.exit(packages.length ? 1 : 0);
`;

type Pkg = { version: string; dev?: true; vuln?: string; cwe?: string[] };
const lock = (packages: Record<string, Pkg>) =>
  JSON.stringify({
    packages: {
      "": {},
      ...Object.fromEntries(
        Object.entries(packages).map(([n, p]) => [`node_modules/${n}`, p]),
      ),
    },
  });

// A git hook sets GIT_DIR and friends, which would send these commands to the real repository.
const env = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_")),
);

/** Runs the gate on `head` in a repository whose only commit has `base`. */
function gate(
  base: Record<string, Pkg>,
  head: Record<string, Pkg>,
  args: string[],
  extra: Record<string, string> = {},
) {
  const dir = mkdtempSync(join(tmpdir(), "osv-gate-"));
  const git = (...a: string[]) =>
    execFileSync(
      "git",
      ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...a],
      { cwd: dir, env },
    );
  mkdirSync(join(dir, "bin"));
  writeFileSync(join(dir, "bin/osv-scanner"), FAKE);
  chmodSync(join(dir, "bin/osv-scanner"), 0o755);
  git("init", "-q");
  writeFileSync(join(dir, "package-lock.json"), lock(base));
  git("add", "package-lock.json");
  git("commit", "-q", "--no-gpg-sign", "-m", "base");
  writeFileSync(join(dir, "package-lock.json"), lock(head));
  const run = spawnSync(process.execPath, [GATE, ...args], {
    cwd: dir,
    encoding: "utf8",
    env: {
      ...env,
      PATH: join(dir, "bin") + delimiter + process.env["PATH"],
      ...extra,
    },
  });
  return { status: run.status, out: run.stdout + run.stderr };
}

const devVuln = {
  tool: { version: "1.0.0", dev: true, vuln: "GHSA-dev" },
} as const;
const change = ["--base", "HEAD"];

describe("osv-gate", () => {
  it("lets a change through when the base has the same dev advisory, and prints it", () => {
    const r = gate(devVuln, devVuln, change);
    expect(r.out).toContain("warn  tool@1.0.0");
    expect(r.status).toBe(0);
  });

  it("does not count a version bump inside the same advisory as new", () => {
    const head = { tool: { ...devVuln.tool, version: "1.0.1" } };
    expect(gate(devVuln, head, change).status).toBe(0);
  });

  it("stops a change that brings a dev advisory", () => {
    const r = gate({}, devVuln, change);
    expect(r.out).toContain("new in this change");
    expect(r.status).toBe(1);
  });

  it("stops every change while a runtime dependency has an advisory", () => {
    const both = { lib: { version: "2.0.0", vuln: "GHSA-lib" } };
    const r = gate(both, both, change);
    expect(r.out).toContain("runtime dependency");
    expect(r.status).toBe(1);
  });

  it("stops on malware even when the base has it", () => {
    const both = {
      tool: { version: "1.0.0", dev: true, vuln: "MAL-1" },
    } as const;
    expect(gate(both, both, change).status).toBe(1);
    // As OSV has ua-parser-js 0.7.29: GitHub's id, and the CWE for embedded malicious code.
    const pkgs: Record<string, Pkg> = {
      "ua-parser-js": {
        version: "0.7.29",
        dev: true,
        vuln: "GHSA-pjwm-rvh2-c87w",
        cwe: ["CWE-506", "CWE-912"],
      },
    };
    const r = gate(pkgs, pkgs, change);
    expect(r.out).toContain("(malware)");
    expect(r.status).toBe(1);
  });

  it("fails on any finding without a base, and passes when there is none", () => {
    expect(gate(devVuln, devVuln, []).status).toBe(1);
    expect(gate({}, {}, []).status).toBe(0);
  });

  it("fails when the scan fails or the base can't be read", () => {
    expect(gate({}, {}, change, { FAKE_STATUS: "127" }).status).toBe(1);
    expect(gate({}, {}, ["--base", "no-such-ref"]).status).toBe(1);
  });

  it("fails on arguments it doesn't know", () => {
    expect(gate({}, {}, ["--base"]).status).toBe(1);
    expect(gate({}, {}, ["--bse", "HEAD"]).status).toBe(1);
  });
});
