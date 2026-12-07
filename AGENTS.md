# AGENTS.md

Guidance for AI coding agents (and humans) working in this repository.

This is the open-source C2PA **signing and verification** stack behind RealReel.
It is **security-sensitive cryptographic code** — treat every change accordingly.

## Golden rules

1. **Behavior-preserving by default.** Do not change cryptographic, protocol, or
   trust-model behavior unless that is explicitly the task. Prefer the smallest
   change that works.
2. **Keep every suite green.** Run the tests (see _Commands_) and update any
   test a change breaks. Add a new test only when the change needs one: a
   security invariant, a bug that could come back, or logic the code doesn't
   make obvious. Trivial wiring doesn't need one.
3. **Never weaken a security invariant to make a test pass.** If an invariant is
   in your way, stop and surface it — don't route around it.
4. **No secrets, ever.** The CA signing key is **not** in this repo (it lives in
   an HSM); `verifier/trust-sources/` holds only **public** certificates.
5. **Report vulnerabilities privately** (see `SECURITY.md`) — never in a public
   issue or PR.

## Repository layout

| Workspace     | What it is                                                    | Runtime         |
| ------------- | ------------------------------------------------------------ | --------------- |
| `trust-core/` | Shared trust list, action policies, C2PA manifest shapes.    | TypeScript      |
| `verifier/`   | C2PA verification microservice (chain, revocation, attest).  | TypeScript/Node |
| `native/`     | Hardware-backed capture-signing module + TS bridge.          | Swift / Kotlin  |
| `ca/`         | Enrollment / certificate-authority + challenge functions.    | TypeScript/Deno |

## Commands

```bash
npm install                         # install + link npm workspaces (Node >= 24)
npm test                            # run everything (trust-core + verifier + ca + native bridge)
npm run test:trust-core             # vitest
npm run test:verifier               # vitest
npm run typecheck:verifier          # tsc, src only
npm run test:ca                     # deno test — needs Deno >= 2
npm run test:native                 # vitest — the native TS bridge
( cd native && npx tsc --noEmit )   # typecheck the native TS bridge
npm run lint                        # every workspace: deno lint + fmt, then eslint
npm run lint:deno                   # just the Deno services
npm run lint:native                 # just the native TS bridge
npm run lint:ts                     # just trust-core + verifier
npm run lint:fix                    # apply what's auto-fixable
```

Binary test fixtures live in **Git LFS**. If `verifier/__tests__/fixtures/*`
look like ~130-byte text stubs, run `git lfs pull`.

`npm run lint` covers every workspace: the **Deno** services (`deno lint` +
`deno fmt --check`), **`native/`** (ESLint 9 flat config, base from
`expo-module-scripts`, `--max-warnings 0` because universe reports Prettier
violations as warnings), and **`trust-core/` + `verifier/`** (type-aware ESLint,
root `eslint.config.mjs`).

That last one is a small rule set, not `recommendedTypeChecked` — typescript-eslint
can't run on TypeScript 7, so it lints with a different TypeScript than `tsc`
uses. `eslint.config.mjs` explains which rules survive that split and why.

## Conventions

- TypeScript in `trust-core` / `verifier` / the `native` bridge; Deno-flavored
  TypeScript in `ca`; Swift + Kotlin in `native`.
- The verifier abstracts its datastore behind ports (`verifier/src/ports.ts`):
  an integrator swaps the backend by passing a `datastore` to `verify()`. The
  default is the Postgres adapter in `verifier/src/db.ts`.
- Comments should earn their place — explain non-obvious **why** (especially
  security invariants and external-spec references), not the obvious **what**.

## Releasing

See [`RELEASING.md`](./RELEASING.md) for the full release flow of every
releasable artifact. The one rule to remember while coding: for any change to a
**workspace** package — `@realreel/c2pa-trust-core` (`trust-core/`),
`@realreel/photo-attest` (`native/`), or the private `@realreel/verifier`
(`verifier/`) — add a changeset and commit it alongside your change:

```bash
npx changeset                       # pick the package(s) + semver bump + changelog line
```

That drives version + changelog for all three. The two public packages publish
to npm on the "Version Packages" merge; the verifier is versioned but not
published — it ships as a container cut by a manual `verifier-v<semver>` tag.
`ca/` isn't a workspace and needs no changeset. Neither does a change that only
touches **devDependencies** (most Dependabot bumps): the verifier image installs
with `--omit=dev` and the published packages' build output is unchanged — unless
the tool change alters what ships (e.g. a compiler bump that changes emitted
output). A **runtime** dependency bump does need one; one changeset per batch is
fine. Details in `RELEASING.md`.

## Don't

- Don't run, assume, or require a native/device build here — Swift/Kotlin need a
  full Expo + Xcode/Gradle toolchain and can't be compiled in this repo.
- Don't add a dependency on the closed-source RealReel application.
- Don't relax attestation, revocation, or certificate-chain-validation checks.

See `CONTRIBUTING.md`, `TRUST_ARCHITECTURE.md`, and `SECURITY.md` for more.
