# brnr-e2ee

SPEC.md is normative. A change to protocol behaviour starts there, and anything that changes bytes on the wire needs a new suite id and a new major version (SPEC §17).

## Checks

- Install with `npm ci --ignore-scripts`. `npm run verify` is the CI gate; one test file is `npx vitest run test/ratchet.test.ts`.
- The wall-clock test in `test/bench.test.ts` compares against a baseline from one laptop. If only that fails, rerun with `BENCH_SKIP_WALLCLOCK=1`, as CI does. Don't record a new baseline to get it green.
- `npm run mutation` is slow and not in CI. Run it after changing `src/` logic or removing tests.

## Traps

- `vectors/*.json` are a contract with other implementations. If `vectors:check` fails, the code is wrong unless the change was meant to alter them. `npm run vectors:gen` is only for that case.
- `scripts/ref/ref.mjs` is an independent implementation written from SPEC.md with `node:crypto` only. Don't import from `src/` or copy code from it, or `ref:check` stops proving anything.
- In a test helper, the argument under test has no default value. A default fires on `undefined`, so a negative test for `undefined` silently receives the valid input. Use `null` for "absent".
- Runtime dependencies are an exact, pinned allowlist in `scripts/check-deps.mjs`. Don't add one.

## Shipping

`main` takes changes only through pull requests, with linear history. Merge your own with `gh pr merge <n> --squash` once its checks are green and an agent that did not write it has reviewed the diff; never with `--admin`. An open issue "Known vulnerabilities in package-lock.json" is work to pick up: it stops the next release. Pushing a `vX.Y.Z` tag publishes to npm and updates the API docs. CONTRIBUTING.md has the pull request and release steps.
