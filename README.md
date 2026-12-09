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

Every rule dropped, and why, is in [`rules.lock.json`](rules.lock.json).

## How it is kept honest

- `scripts/build.py` builds `dist/` from the pinned sources and the
  contributions; CI fails when the committed `dist/` is not what they build.
- Rules are deduplicated by name and by body: the same rule from two sources
  is in the set once.
- A contribution's pull request is checked by `scripts/verify_contribution.py`
  from the base branch, on the pull request's files read as data: nothing from
  a pull request is executed. It is merged only when every file passes and
  touches only `contributions/`.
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
