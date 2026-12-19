# AGENTS.md

Guidance for AI coding agents working in this repository.

## Rules

1. **Preserve behavior by default.** Change cryptographic, protocol, or
   trust-model behavior only when that is explicitly the task, and prefer the
   smallest change that works: this code is what makes a RealReel signature
   trustworthy, so a behavior change here is a security change.
2. **Don't relax attestation, revocation, or certificate-chain-validation
   checks, and never weaken a security invariant to make a test pass.** If one
   is in your way, stop and surface it rather than route around it: these
   checks are what a verification result rests on.
3. **Keep every suite green.** Run the tests and update any test a change
   breaks. Add a new test only when the change needs one: a security
   invariant, a bug that could come back, or logic the code doesn't make
   obvious. Trivial wiring doesn't need one.
4. **No secrets.** This repository is public, so anything committed here is
   published. The CA signing key lives in a Cloud KMS HSM, and
   `verifier/trust-sources/` holds only public certificates.
5. **Report vulnerabilities privately**, as `SECURITY.md` describes, never in a
   public issue or PR, so nothing is disclosed before a fix ships.
6. **Don't add a dependency on the closed-source RealReel application.** This
   repository is open source and has to build and run on its own.
7. **Don't run or require a native build.** Swift and Kotlin need the full
   Expo + Xcode/Gradle toolchain, which this repository doesn't have.
8. **Keep the verifier's stateful lookups behind the `VerifierDatastore` port**
   (`verifier/src/ports.ts`), because integrators swap the Postgres default
   through it.
9. **Comments explain the non-obvious why** (security invariants,
   external-spec references), not the what, because reviewers of this code
   need the reasoning and a restated what goes stale.

## Tests

```bash
npm test                            # every suite; needs Node >= 24, Deno >= 2, ffmpeg/ffprobe and openssl
npm run lint                        # deno lint + fmt, then ESLint
npm run lint:fix                    # apply what's auto-fixable
( cd native && npx tsc --noEmit )   # typecheck the native TS bridge (not part of npm test)
```

Single suites are the `test:*` scripts in the root `package.json`. The
verifier's crJSON harness tests skip without `c2patool` and `faketime` on the
path, while CI fails without them, so a local pass doesn't cover them. Binary
test fixtures live in Git LFS: if `verifier/__tests__/fixtures/*` look like
~130-byte text stubs, run `git lfs pull`.

## Changesets

Add a changeset (`npx changeset`) for any change to an npm workspace (the
`workspaces` in the root `package.json`) and commit it with the change, because
Changesets drives each workspace's version and changelog. Directories outside
the workspaces, such as the Deno services, need none. Neither does a change that
only touches devDependencies (most Dependabot bumps), because the verifier image
installs with `--omit=dev` and the published packages' build output is
unchanged, unless the tool change alters what ships (e.g. a compiler bump that
changes emitted output). A runtime dependency bump does need one; one changeset
per batch is fine.
