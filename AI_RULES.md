# Working rules

1. **Licences first.** A source or a rule enters `dist/` only under a licence in
   `licenses.json`. Adding a licence or a source is a reviewed change with the
   reasoning in `sources.json` `note`. Never relax a check to let a rule in.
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
