# Tueri Threat Signatures

Free, open detection content — YARA rules and SHA-256 hashes, host IDS and
network IDS rules, and SAST (Opengrep) rules — built from open-licence sources
and from the signatures Tueri Core deployments confirm and contribute. Anyone
can use them; every Tueri Core reads them by default. This is the one home for
every rule Tueri Core ships.

Three shapes, on purpose:

- **`dist/product/`** — the **merged bundle**. Rules from many sources, taken
  apart, checked and written into one file each. Only permissive licences may
  enter it (`licenses.json`), because merging content is where licences mix.
- **`dist/nids/`, `dist/hids/`** — **mirrors**. A whole upstream ruleset copied
  file by file into its own area, with upstream's own licence beside it.
  Nothing is merged, so each corpus keeps exactly the licence it arrived under
  — including GPLv2, which the merged bundle can never carry.
- **`dist/sast/microhealth/`** — the **static-analysis bundles**, assembled
  here from several upstreams (`upstream/`, `rules/microhealth/` and the
  contributed signatures), each rule carrying its own licence, in two
  audiences: `product.yaml` (permissive only — what a product may ship) and
  `internal.yaml` (also the copyleft and Commons Clause rules, which
  MicroHealth runs on its own code and never sells). Everything that produced
  them — the sources, the engine pin, the overrides, and the one reusable
  security-scan workflow every MicroHealth repository calls — moved here from
  MicroHealthLLC/sast-rules in December 2026, so there is one home for every
  rule Tueri Core ships.

## Subscribe

| File | What |
|---|---|
| [`dist/product/yara.yar`](dist/product/yara.yar) | Every YARA rule, each with `license`, `tueri_source`, `tueri_source_url` and its author in its meta |
| [`dist/product/sha256.txt`](dist/product/sha256.txt) | SHA-256s of malware, one a line: `<sha256> <name>` |
| [`dist/product/hids.xml`](dist/product/hids.xml) | HIDS rules (Wazuh/OSSEC syntax) |
| [`dist/product/nids.rules`](dist/product/nids.rules) | Suricata rules, sids 9,000,000 and up |
| [`dist/product/sast/`](dist/product/sast/) | Opengrep rules, one file per contribution (also in the bundles below as `mh.tueri.*`) |
| [`dist/nids/etopen/`](dist/nids/etopen/) | Emerging Threats Open for Suricata, mirrored whole (part BSD, part GPLv2 — `dist/nids/etopen/LICENSE` says which sids) |
| [`dist/hids/ossec/`](dist/hids/ossec/) | OSSEC's decoders and rules, mirrored whole (GPLv2) |
| [`dist/hids/sigma/`](dist/hids/sigma/) | SigmaHQ's rules, mirrored whole (DRL-1.1) |
| [`dist/sast/microhealth/product.yaml`](dist/sast/microhealth/product.yaml) | The SAST bundle a product may ship: MIT and Apache-2.0 rules only, for Opengrep/Semgrep |
| [`dist/sast/microhealth/internal.yaml`](dist/sast/microhealth/internal.yaml) | The same plus the copyleft and Commons Clause rules — MicroHealth's own CI scans; never shipped in a product |
| [`dist/sast/microhealth/SHA256SUMS`](dist/sast/microhealth/SHA256SUMS) | What every scan verifies before it runs |
| [`dist/NOTICE.md`](dist/NOTICE.md) | Every source and mirror, its licence and copyright |
| [`dist/SHA256SUMS`](dist/SHA256SUMS) | Checksums of the files above |

Read them from `main`, e.g.
`https://raw.githubusercontent.com/MicroHealthLLC/threat-signatures/main/dist/product/yara.yar`.
In Tueri Core they are the feeds **Tueri Threat Signatures** and **Tueri Threat
Signatures (malware SHA-256s)**, on by default.

## What to use it for

| You want to | Use | With |
|---|---|---|
| Find malware in files on disk, in uploads, in a mail gateway or an archive | `dist/product/yara.yar` | any YARA 4.x engine (`yara -r dist/product/yara.yar <dir>`), YARA-X, ClamAV (`.yar` is accepted), Tueri Core's own scanner |
| Block or flag known malware by its exact hash | `dist/product/sha256.txt` | an EDR or antivirus custom-IOC list, a SIEM lookup table, a mail or web proxy, `sha256sum` and `grep` |
| Alert on a host's logs | `dist/product/hids.xml` | Wazuh or OSSEC (as a local rules file), Tueri Core's HIDS |
| Alert on network traffic | `dist/product/nids.rules` | Suricata (`rule-files:`), Tueri Core's NIDS |
| Find vulnerable or malicious code in a repository | `dist/product/sast/` | Opengrep or Semgrep (`opengrep scan --config dist/product/sast/ .`) |
| Run the whole static-analysis corpus Tueri Core's code scanner runs | `dist/sast/microhealth/product.yaml` | Opengrep or Semgrep (`opengrep scan --config dist/sast/microhealth/product.yaml .`) |

They are detection content: they tell you a thing matches. None of them is
an instruction to delete anything. Test new rules on your own clean files
before you let anything act on a match by itself.

## Licensing

**`dist/NOTICE.md` and `dist/licenses/` go with any copy.** Every YARA rule
also carries its own `license`, `author` and source in its meta; keep them.

Everything in **`dist/product/`** you may use, copy and redistribute, including
inside a commercial product, on the permissive terms below. The **mirrored
areas** (`dist/nids/`, `dist/hids/`, `dist/sast/`) are redistributable too, each
on its own upstream licence and not on these terms: `dist/hids/ossec/` is GPLv2
throughout, `dist/nids/etopen/` is BSD for sids 2000000–2799999 and GPLv2 for
sids 1–3464 and 100000000–100000908 (its own `LICENSE` is the statement),
and `dist/hids/sigma/` is DRL-1.1. They are copied verbatim and never merged
with anything, so taking one area carries that area's licence and no other.
Read the licence file in the area you take.

**`dist/sast/microhealth/`** is neither: it is built here, and each rule
states its own licence in `metadata.mh_license`. `product.yaml` carries only
MIT and Apache-2.0 rules, which is why it is the bundle a product ships.
`internal.yaml` also carries GPL-2.0, LGPL-2.1, LGPL-3.0 and
LGPL-2.1-with-Commons-Clause rules: redistributable under those licences (the
full texts ship beside it in `licenses/`), never sold, and never in a
product. The build and `scripts/validate_dist.py` both refuse a rule in a
bundle its licence does not allow.

| Content | Licence | What it asks |
|---|---|---|
| This repository's scripts, workflows and docs, and every contribution under `contributions/` (and what is built from them) | [MIT](LICENSE), MicroHealth, LLC | Keep the copyright and licence notice |
| Rules and hashes from the upstream sources below | each source's own: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, CC0-1.0, or the Detection Rule License 1.1 (DRL) | Keep the notice; Apache-2.0 also asks you to say what changed (every rule's meta names its source); the **DRL** asks that a rule's author be credited where the rule is used and, where practicable, in what a match shows |
| `dist/nids/etopen/` | BSD-3-Clause and GPL-2.0-only, per sid | Keep the notice; the GPLv2 sids carry GPLv2's conditions on anything you redistribute them in |
| `dist/hids/ossec/` | GPL-2.0-only, Trend Micro Inc. | GPLv2's conditions on anything you redistribute it in |
| `dist/hids/sigma/` | DRL-1.1, SigmaHQ and the rule authors | Credit the rule's author where the rule is used |
| `dist/sast/microhealth/product.yaml` | MIT and Apache-2.0, per rule (`metadata.mh_license`); MicroHealth, LLC, GitLab Inc. and the gosec authors | Keep the notice (`NOTICE.md` and `licenses/` ship beside the bundle); Apache-2.0 also asks you to say what changed, which the bundle's own header does |
| `dist/sast/microhealth/internal.yaml` | the above **and** GPL-2.0 (flawfinder-derived), LGPL-2.1, LGPL-3.0, LGPL-2.1-with-Commons-Clause (the archived Opengrep registry, licensor Semgrep, Inc.) | Each licence's own conditions on anything you redistribute it in; the Commons Clause rules may not be **sold**. MicroHealth runs them on its own code and publishes them here free of charge — neither is a sale |

Only the permissive licences above are let into the **merged bundle**
(`licenses.json`, enforced by the build) — a mirror is a separate area under
its own licence and is never merged into it. A
rule whose own meta names another licence — non-commercial (CC BY-NC), GPL —
is dropped even when its repository is open, and so are GPL rule sets,
Elastic's rules (Elastic License 2.0) and abuse.ch's exports whose
commercial use may need a Spamhaus subscription. Every rule dropped, and why,
is in `rules.lock.json`. This summary is not legal advice; the licence texts
in `dist/licenses/` are what applies.

## Forks

Fork it freely. A fork gets the files, never this repository's secrets:
GitHub does not copy secrets into a fork, a pull request from a fork runs
without them, and every workflow job that uses a secret or pushes is limited
to `MicroHealthLLC/threat-signatures` itself, so a fork that turns Actions on
runs none of them. A Tueri Core deployment contributes through a fork with
its own token; the contributions workflow here reads that pull request's
files as data and never runs anything from it.

## Where the content comes from

- **Open-licence sources**, each pinned to one commit in [`sources.json`](sources.json):
  ditekSHen, ReversingLabs, bartblaze, ESET, Neo23x0 signature-base, InQuest,
  Mandiant's red-team countermeasures, BinaryAlert, Volexity, JPCERT/CC,
  Stairwell, SEKOIA.IO, Trellix ATR, Embee Research, elceef, WithSecure,
  Google GCTI, and Cisco Talos' IOC lists. Only licences in
  [`licenses.json`](licenses.json) are taken — MIT, Apache-2.0, BSD-2/3,
  CC0 and the Detection Rule License 1.1. A rule whose own meta names another
  licence (CC BY-NC, GPL) is dropped even when its repository is open.
  GPL rule sets, Elastic's rules and abuse.ch's commercial-use-restricted
  exports are not used.
- **Contributions** from Tueri Core deployments (`contributions/`), MIT. A
  deployment proposes a signature only after it passed that deployment's own
  checks (its YARA engine and a scan of clean system files, its HIDS
  validator, NIDS and SAST checks, abuse.ch corroboration of a hash), a
  separate AI review, and a person's thumbs up or the AI policy's confidence.
  A contribution carries the signature and its public references, never a
  host name, file path, address, project or person.

- **SAST upstreams** (`sources.json` `sast`): GitLab's SAST rules (per-file
  MIT, Apache-2.0 from gosec, GPL-2.0 from flawfinder, LGPL — GitLab's own
  Enterprise-Edition-licensed folder is neither vendored nor bundled), the
  archived Opengrep community registry (LGPL-2.1 with the Commons Clause,
  internal bundle only), MicroHealth's own rules, and the SAST signatures
  Tueri Core contributes. Vendored under `upstream/`, so a reviewer reads the
  rules themselves in the pull request that moves them.

Every rule dropped, and why, is in [`rules.lock.json`](rules.lock.json) —
the licence ones, the ones that are not a verdict about a file, and the SAST
rules a category filter or an override turns off.

## Static analysis: the rules, the engines and the one scan workflow

The SAST half of this repository is a producer, not a mirror. It builds the
Opengrep bundles every MicroHealth repository is scanned with, pins the
engines those scans run, and holds the one reusable workflow that runs them.

**Call it from a repository** (this is the whole integration):

```yaml
jobs:
  security:
    permissions: {contents: read, actions: read, security-events: write, id-token: write}
    uses: MicroHealthLLC/threat-signatures/.github/workflows/security-scan.yml@main
    with:
      aws_region: ${{ vars.AWS_REGION_EAST_1 }}
      zap_target: ${{ vars.ZAP_TARGET_URL }}
    secrets: inherit
```

`@main` on purpose: `main` is the release branch, so every run takes the
newest rules. The workflow runs SAST (Opengrep), Trivy (dependencies,
secrets, misconfiguration, images), the CycloneDX SBOM and ZAP, in parallel,
and ends in one report; each scanner is on by default and switched off with
its input. A scanner that was on and produced no report fails the run — a
scan that did not run never reads as a clean one.

**What is where**

| | |
|---|---|
| `sources.json` `sast` | every SAST upstream, pinned to a tag or commit |
| `upstream/<source>/` | those upstreams' rule files, vendored verbatim — never edited by hand |
| `rules/microhealth/` | the rules MicroHealth writes, and our narrowed copies of upstream rules, each with its own `# License:` header and its `opengrep scan --test` fixture |
| `overrides.yaml` | every rule turned off, re-graded, refined or given an allow-list — each with its reason, and a fixture in `tests/refine/` |
| `licenses.json` | which licence may enter which bundle; the build and `validate_dist.py` both enforce it |
| `engine.json` | the Opengrep release (sha256 per architecture) and MicroHealth's FIPS Trivy build (url and sha256) every scan verifies before it runs |
| `fips-images.json` | the MicroHealth FIPS base images every scan container is built FROM, pinned `tag@digest` |
| `consumers.yaml` | the repositories that run this one; a release moves the pin of any that pins a commit |
| `rules.lock.json` `sast` | every SAST rule ever shipped: source, upstream path, licence, content hash, bundles and status (`active`, `disabled`, `excluded`, `retired`) with the reason. Tueri Core reads it to tell "the rule was withdrawn" from "the code was fixed" |

**Ids never move.** A rule is `mh.<source>.<upstream id>`, so a moved upstream
file or a renamed folder never changes a finding's identity. A rule that
leaves its source is kept in the lock as `retired`, never deleted.

**Workflows**: `security-scan.yml` (the one callers use) calls `opengrep.yml`,
`trivy.yml` and `zap.yml` at its own commit; `engines.yml` builds and
publishes the FIPS Trivy binary as a release of this repository;
`release.yml` tags `vYYYY.M.N` at most once a day when `main` changed what a
scan runs, attaches the bundles, and moves pinned consumers;
`fips-base-images.yml` moves the FIPS image pins and merges that bump itself;
`promote-main.yml` is the promotion other repositories call.

**Scan locally, with the same rules CI uses**: `local/sast.sh` is the wrapper
a repository copies (Tueri Core keeps it as `scripts/sast.sh`); it reads the
workflow reference, fetches this repository at that commit and runs
`scripts/scan-local.sh`, which verifies the bundle against `SHA256SUMS` and
the engine against `engine.json` and scans with no network.

**What a deployment of this repository needs**: the secrets `AWS_ROLE` (OIDC,
to pull the FIPS images from ECR), `PROMOTE_DEPLOY_KEY` (the write deploy key
that pushes `integration` and `main`) and the organisation's `GH_PAT` (to open
the daily pull requests and to move consumers' pins), and the variable
`AWS_REGION_EAST_1`. Without `GH_PAT` the update branches are pushed and the
run says where to open the pull request by hand; without `AWS_ROLE` nothing
that builds a scan container can run, and the run says so rather than passing.

## How it is kept honest

- **Every rule has to be a verdict about a file.** A public feed carries two
  kinds of rule that look alike to a scanner. A *detection* rule says a file
  **is** a particular piece of malware. A *hunting* rule is written to find a
  file worth **looking at** — a technique, a packer, a capability, a sample
  someone uploaded — and is usually right about the file and still wrong as a
  verdict: "this binary was built by PyInstaller" is true of a great many
  harmless programs. `scripts/purpose.py` reads what the rule's author wrote —
  its name (`HUNT_`, `SUSP_`, `Capability_`, `PUA_`, `CVE_`, `*_hunt`), its
  tags, a `score` under 70, a `false_positives` meta that names some, a
  description that says "suspicious" or "possible", an author or description
  that says a machine mined it — and drops those, with the reason, into
  `rules.lock.json`. It also drops a rule **every** string of which is a word
  ordinary files contain: YARAify's `NSVPS_Hydra_SSH_Bruteforce` is "libssh"
  and two of "root", "admin", "password", "123456" — an SSH brute-force tool,
  and also every Ansible module that configures sshd. A rule that names a
  *tool* rather than a family (signature-base's `HKTL_`, ditekSHen's
  `INDICATOR_KB_CERT_` certificate serials) is **not** judged on its name: it
  is a verdict about a particular file, and the string check decides it on the
  evidence. This is why: on 2026-12-09 one fleet raised 2,350 quarantine
  proposals in a day and every one was a person's own file, raised by 51
  community rules of exactly those two kinds.
- **Every rule in `dist/` is read again before anything ships.**
  `scripts/validate_dist.py` runs in CI on every pull request, and again
  before `main` moves: it reads `dist/` itself and puts every rule back
  through its own corpus's check — the YARA bundle through the purpose and
  common-string checks, every Suricata rule through its syntax and sid
  check, every OSSEC file through its rule-id check, every Sigma rule through
  its structure check, and every SAST rule through the shape Opengrep
  requires **and the licences its own bundle may carry**, so a copyleft or
  Commons Clause rule cannot reach the product bundle however it got there.
  A rule whose first key is not its `id` fails too: it would hide inside the
  rule before it and never be read. So a rule cannot reach a deployment because somebody
  edited `dist/` by hand, because a pin moved without the build running, or
  because a check was added after the content was. An area that reads as
  empty fails too: nothing measured is never a pass.
- **A mirror is checked rule by rule as it lands**, and anything that does not
  read as a rule is dropped with its reason in `rules.lock.json` — never
  passed through, and never thinned without saying so. The checks are written
  to upstream's real files, not to an idea of them: OSSEC's own `decoder.xml`
  is not well-formed XML (a `<pcre2>` body carries raw `<` and `>`) and its
  parser reads it anyway, so the check reads its shape instead of parsing it.
- `scripts/build.py` builds `dist/` from the pinned sources, the mirrors and
  the contributions; CI fails when the committed `dist/` is not what they
  build. A mirror whose pin has not moved and whose files still carry the
  digests `rules.lock.json` recorded is reused as it stands, so an upstream
  that republishes over one URL every day (Emerging Threats) is never
  re-fetched to prove what is already pinned.
  The same two checks run on every contribution before it is merged, so a
  rule that is not a verdict cannot come in that way either.
- Rules are deduplicated by name and by body: the same rule from two sources
  is in the set once.
- A contribution's pull request is checked by `scripts/verify_contribution.py`
  from the base branch, on the pull request's files read as data: nothing from
  a pull request is executed. It is merged automatically only when every file
  passes, touches only `contributions/`, and comes from a MicroHealthLLC
  member or the contribution relay's account (`TRUSTED_CONTRIBUTORS`); anyone
  else's waits for a person, because every Tueri Core reads what is merged.
- In Tueri Core, a match from a contributed rule or hash (as against a
  curated source) is a proposal a person decides, never an automatic
  quarantine.
- Upstream sources and mirrors move by a daily pull request a person reviews:
  a GitHub upstream by commit, an archive by its published version with the
  archive's sha256 recorded, so every pin is a digest somebody can check.

## Develop

Python 3.11+. Standard library only, except that the SAST build needs PyYAML
(`scripts/sast.py`): a SAST rule is a YAML document.

```
python3 -m unittest discover -s tests       # the tests
python3 scripts/build.py                    # rebuild dist/ and rules.lock.json
python3 scripts/build.py --check            # what CI runs
python3 scripts/validate_dist.py            # read every shipped rule again
python3 scripts/verify_contribution.py .    # check every contribution
python3 scripts/sync_upstream.py            # move the signature sources and mirrors
python3 scripts/sync_upstream.py sast gitlab  # vendor a SAST upstream at its newest tag
```

The SAST rules also have engine checks, which need a container runtime and a
pull of the FIPS image (`make ecr-login` in most repositories):

```
scripts/ci-run.sh python3 scripts/build.py --check   # in the FIPS CI image
opengrep scan --config dist/sast/microhealth/internal.yaml <dir>   # both bundles must load with 0 errors
opengrep scan --test rules/microhealth               # our own rules' fixtures
OPENGREP=<engine> python3 tests/refine/run.py        # every refinement's fixture
```

Work goes to `integration`; `main` receives integration only, after CI passes.
See [AI_RULES.md](AI_RULES.md).
