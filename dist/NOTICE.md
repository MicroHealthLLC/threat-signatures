# Notices

Tueri Threat Signatures redistributes detection content from the sources below, each under its
own licence, unmodified except for the meta lines `license` (where it names none), `tueri_source` and `tueri_source_url` added to
each YARA rule. Each rule keeps its author meta. Signatures contributed by Tueri Core deployments
(contributions/) and this repository's own scripts are MIT (LICENSE).

Rules under the Detection Rule License (DRL) 1.1 are licensed under that licence:
https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md. Its conditions ask that the rule's author attribution be kept,
including in a match where reasonably practicable: the rule's `author` meta is kept for that.

| Source | Licence | Copyright | Commit |
|---|---|---|---|
| [ditekshen/detection](https://github.com/ditekshen/detection) | [BSD-2-Clause](https://opensource.org/license/bsd-2-clause) | Copyright 2021 by ditekSHen | `e76c93dcdedf` |
| [reversinglabs/reversinglabs-yara-rules](https://github.com/reversinglabs/reversinglabs-yara-rules) | [MIT](https://opensource.org/license/mit) | Copyright (c) ReversingLabs | `e0a0be54aa1e` |
| [bartblaze/Yara-rules](https://github.com/bartblaze/Yara-rules) | [MIT](https://opensource.org/license/mit) | Copyright (c) bartblaze | `53d575275173` |
| [eset/malware-ioc](https://github.com/eset/malware-ioc) | [BSD-2-Clause](https://opensource.org/license/bsd-2-clause) | Copyright (c) ESET spol. s r.o. | `1889c1d8eecd` |
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | [DRL-1.1](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md) | Florian Roth and the signature-base contributors | `06a9af77fab1` |
| [InQuest/yara-rules](https://github.com/InQuest/yara-rules) | [MIT](https://opensource.org/license/mit) | Copyright (c) InQuest | `922e6a8a2402` |
| [mandiant/red_team_tool_countermeasures](https://github.com/mandiant/red_team_tool_countermeasures) | [BSD-2-Clause](https://opensource.org/license/bsd-2-clause) | Copyright (c) FireEye / Mandiant | `3561b71724db` |
| [airbnb/binaryalert](https://github.com/airbnb/binaryalert) | [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) | Copyright Airbnb, Inc. | `f979bcfc295a` |
| [volexity/threat-intel](https://github.com/volexity/threat-intel) | [BSD-2-Clause](https://opensource.org/license/bsd-2-clause) | Copyright 2022 by Volexity, Inc. | `683296427d8c` |
| [JPCERTCC/jpcert-yara](https://github.com/JPCERTCC/jpcert-yara) | [BSD-3-Clause](https://opensource.org/license/bsd-3-clause) | Copyright 2023 JPCERT Coordination Center | `7837438e7bcb` |
| [stairwell-inc/threat-research](https://github.com/stairwell-inc/threat-research) | [MIT](https://opensource.org/license/mit) | Copyright (c) Stairwell, Inc. | `e5d0aa858575` |
| [SEKOIA-IO/Community](https://github.com/SEKOIA-IO/Community) | [DRL-1.1](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md) | SEKOIA.IO | `23207cb6c450` |
| [advanced-threat-research/Yara-Rules](https://github.com/advanced-threat-research/Yara-Rules) | [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) | Copyright McAfee Advanced Threat Research / Trellix | `1919562a59f1` |
| [embee-research/Yara-detection-rules](https://github.com/embee-research/Yara-detection-rules) | [DRL-1.1](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md) | Matthew (Embee Research) | `ac56d6f6fd2a` |
| [elceef/yara-rulz](https://github.com/elceef/yara-rulz) | [MIT](https://opensource.org/license/mit) | Copyright (c) elceef | `5683b294a12c` |
| [WithSecureLabs/iocs](https://github.com/WithSecureLabs/iocs) | [BSD-2-Clause](https://opensource.org/license/bsd-2-clause) | Copyright (c) WithSecure | `1a8384468dd2` |
| [chronicle/GCTI](https://github.com/chronicle/GCTI) | [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) | Copyright Google LLC | `1c5fd42b1895` |
| [Cisco-Talos/IOCs](https://github.com/Cisco-Talos/IOCs) | [CC0-1.0](https://creativecommons.org/publicdomain/zero/1.0/) | Cisco Talos (CC0 1.0) | `b95464c1c0fb` |

Each source's own licence text (its LICENSE file, or the README that states it) is in dist/licenses/<source>.txt.

## Mirrored corpora

These are whole upstream rulesets, copied file by file into their own area of dist/ with
upstream's own licence files beside them. They are **not** merged with anything and are not
part of dist/product: each keeps exactly the licence it arrived under, and a consumer takes
an area on that licence's terms. Emerging Threats Open is part BSD and part GPLv2 — its own
LICENSE says which sids are which — and OSSEC is GPLv2 throughout.

| Area | Upstream | Licence | Copyright | Pinned to |
|---|---|---|---|---|
| `dist/nids/etopen/` | https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz | BSD-3-Clause and GPL-2.0-only | Copyright 2003-2026 Emerging Threats / Proofpoint, Inc. | version 11352, sha256 `de3a777b82e4` |
| `dist/hids/ossec/` | [ossec/ossec-hids](https://github.com/ossec/ossec-hids) | GPL-2.0-only | Copyright (C) 2003-2013 Trend Micro Inc. | `c09e617dc43c` |
| `dist/hids/sigma/` | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | DRL-1.1 | Copyright SigmaHQ and the rule authors | `06c6890432a0` |
| `dist/sast/microhealth/` | [MicroHealthLLC/sast-rules](https://github.com/MicroHealthLLC/sast-rules) | MIT and Apache-2.0 | Copyright (c) 2026 MicroHealth, LLC; Copyright (c) 2011-present GitLab Inc.; Copyright (c) the gosec authors | `25edbe039411` |
