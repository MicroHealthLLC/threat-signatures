# Tueri Threat Signatures

Free, open malware signatures — YARA rules and SHA-256 hashes, plus HIDS, NIDS
(Suricata) and SAST (Opengrep) rules — built from open-licence sources and from
the signatures Tueri Core deployments confirm and contribute. Anyone can use
them; every Tueri Core reads them by default.

## Subscribe

| File | What |
|---|---|
| [`dist/product/yara.yar`](dist/product/yara.yar) | Every YARA rule, each with `license`, `tueri_source`, `tueri_source_url` and its author in its meta |
| [`dist/product/sha256.txt`](dist/product/sha256.txt) | SHA-256s of malware, one a line: `<sha256> <name>` |
| [`dist/product/hids.xml`](dist/product/hids.xml) | HIDS rules (Wazuh/OSSEC syntax) |
| [`dist/product/nids.rules`](dist/product/nids.rules) | Suricata rules, sids 9,000,000 and up |
| [`dist/product/sast/`](dist/product/sast/) | Opengrep rules, one file per contribution (also in MicroHealthLLC/sast-rules as `mh.tueri.*`) |
| [`dist/NOTICE.md`](dist/NOTICE.md) | Every source, its licence and copyright |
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

They are detection content: they tell you a thing matches. None of them is
an instruction to delete anything. Test new rules on your own clean files
before you let anything act on a match by itself.

## Licensing

You may use, copy and redistribute everything in `dist/`, including inside a
commercial product, as long as you keep the notices: **`dist/NOTICE.md` and
`dist/licenses/` go with any copy**. Every YARA rule also carries its own
`license`, `author` and source in its meta; keep them.

| Content | Licence | What it asks |
|---|---|---|
| This repository's scripts, workflows and docs, and every contribution under `contributions/` (and what is built from them) | [MIT](LICENSE), MicroHealth, LLC | Keep the copyright and licence notice |
| Rules and hashes from the upstream sources below | each source's own: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, CC0-1.0, or the Detection Rule License 1.1 (DRL) | Keep the notice; Apache-2.0 also asks you to say what changed (every rule's meta names its source); the **DRL** asks that a rule's author be credited where the rule is used and, where practicable, in what a match shows |

Only those licences are let in (`licenses.json`, enforced by the build). A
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

Every rule dropped, and why, is in [`rules.lock.json`](rules.lock.json) —
the licence ones, and the ones that are not a verdict about a file.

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
- `scripts/build.py` builds `dist/` from the pinned sources and the
  contributions; CI fails when the committed `dist/` is not what they build.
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
- Upstream sources move by a daily pull request a person reviews.

## Develop

Standard library Python 3.11+ only.

```
python3 -m unittest discover -s tests     # the tests
python3 scripts/build.py                  # rebuild dist/ and rules.lock.json
python3 scripts/build.py --check          # what CI runs
python3 scripts/verify_contribution.py .  # check every contribution
```

Work goes to `integration`; `main` receives integration only, after CI passes.
See [AI_RULES.md](AI_RULES.md).
