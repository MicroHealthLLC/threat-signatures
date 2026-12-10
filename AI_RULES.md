# Working rules

1. **Licences first.** A source or a rule enters a bundle of `dist/` only
   under a licence `licenses.json` allows **in that bundle**
   (`scripts/licenses.py` is the one answer; `product` is what a product may
   ship, `internal` is what MicroHealth may run on its own code). Adding a
   licence, widening a licence's bundles, or adding a source is a reviewed
   change with the reasoning in `sources.json` `note`. Never relax a check to
   let a rule in.
2. **Nothing about a deployment.** A contribution is the signature, its family,
   why, its public https references, and how it was confirmed. `scripts/checks.py`
   `PROVENANCE_KEYS` is the whole list; never widen it to a host, path, address,
   project or person.
3. **Never execute a pull request.** The contributions workflow runs the base
   branch's scripts on the pull request's files as data. Never check out the
   pull request's head in a `pull_request_target` job.
4. **Generated files are generated.** `dist/` and `rules.lock.json` come from
   `scripts/build.py`; never edit them by hand. `sources.json` `commit` moves
   only through `scripts/sync_upstream.py`.
5. **Mirror Tueri Core.** `scripts/checks.py` mirrors Tueri Core's
   `backend/app/threat_signatures.py` (identity, normalisation, the checks),
   `license_id` mirrors `agent-go/internal/avdefs/feeds.go` `LicenseID`, and
   `scripts/purpose.py` mirrors `agent-go/internal/avdefs/purpose.go`
   (`Hunting`) and the cheap half of `agent-go/internal/avscan/breadth.go`
   (`TooBroad`), with the same word list
   (`agent-go/internal/avscan/common_words.txt.gz`). Change both together.
7. **Only a verdict about a file goes into `dist/`.** A hunting rule — one
   written to find a file worth looking at rather than to say a file IS
   malware — and a rule every string of which is a word ordinary files
   contain are dropped, with the reason, by `scripts/purpose.py`. Everything
   in `dist/` is read by every Tueri Core by default and a match there can
   quarantine someone's file, so never relax that gate to let a rule in; a
   rule that belongs in the set and is refused is a bug in `purpose.py`, and
   is fixed there and in Tueri Core together.
6. **integration, then main.** Every change goes to `integration`; `main` is
   moved by CI from integration only.

## 8. A mirror is upstream's files, not ours

`dist/product/` is merged content and only permissive licences may enter it
(rule 1). `dist/nids/` and `dist/hids/` are **mirrors**: one upstream ruleset
each, copied file by file with upstream's own licence beside it, never merged
with anything and never folded into the bundle. That separation is the only
reason this repository can hold GPLv2 content (OSSEC, Emerging Threats' GPL
sids) and still promise that `dist/product/` is permissive. Never merge a
mirror into the bundle, never move a file between areas, and never add a
mirror without reading its licence and writing it into `sources.json` and
`dist/NOTICE.md`.

Every mirrored rule is checked as it lands and again, from `dist/` itself, by
`scripts/validate_dist.py` before `main` moves. Write a check to upstream's
real files: when a check starts dropping content upstream genuinely ships, the
check is wrong, not upstream. Fix the check, never the corpus — and never let
a mirror land empty, because nothing measured is not a pass.


## 9. The SAST corpus is built here, and the scan workflow lives here

Since December 2026 this repository also produces MicroHealth's static-analysis
rules and runs the security scan every MicroHealth repository calls
(`MicroHealthLLC/threat-signatures/.github/workflows/security-scan.yml@main`).
It came from MicroHealthLLC/sast-rules, which is archived. A change merged to
`main` is a release every caller runs on its next scan.

- **Never edit `upstream/`.** It is the verbatim source of every bundle;
  `scripts/sync_upstream.py sast <source>` is the only thing that writes it.
  A false positive is fixed by narrowing, in this order: a `refine:` in
  `overrides.yaml` with a fixture in `tests/refine/`; an `allow:` for a known
  text shape; a changed copy in `rules/microhealth/<language>/` with
  `mh_replaces`, its own `# ruleid:` / `# ok:` fixture (listed in
  `.sastignore`) and the old id disabled with a reason naming the copy; and
  only then `disable` with a reason. Every narrowing says which repository
  tripped it, how many hits, the shape it now skips and what it STILL reports.
  Never narrow a rule until its real finding stops being reported to make a
  consumer's scan green.
- **A rule's id never moves.** `mh.<source>.<upstream id>`, and a rule that
  leaves its source stays in `rules.lock.json` as `retired`. Tueri Core
  resolves findings on that distinction; losing it resolves findings that were
  never fixed.
- **`internal` is not for a product.** `product.yaml` is permissive only; the
  copyleft and Commons Clause rules live in `internal.yaml`, which MicroHealth
  runs on its own code and never sells. Tueri Core's code scanner ships
  `product.yaml`. The bundle a rule may enter is decided once, in
  `licenses.json`, and checked twice: by the build, and from `dist/` itself by
  `scripts/validate_dist.py`.
- **Keep `security-scan.yml`'s interface.** Its inputs, secrets and the
  `sast` / `trivy` / `zap` / `report` jobs are a contract with every repository
  that calls it; renaming an input breaks them silently and nothing here fails.
  Add inputs, never rename or remove one, and keep every scanner on by default.
- **No new outbound destination.** GitHub, GitLab (the vendored rules), the
  pinned downloads the workflows already make, and MicroHealth's AWS account
  for ECR. Never a notification, webhook or messaging call, in a workflow, a
  script or a rule. Rules never execute anything and never reach the network:
  the engine runs with `--network none`.
- **No release ships a stale FIPS image.** `fips-base-images.yml` alone moves
  the pins in `fips-images.json`; `ci.yml` and `release.yml` refuse a stale or
  unresolvable one (`scripts/fips_bump.py --check`). Never hand-type a digest.
- **Secrets never reach a fork.** Every job that uses one is limited to
  `MicroHealthLLC/threat-signatures`. A pull request from a fork runs without
  them, and must keep doing so.
