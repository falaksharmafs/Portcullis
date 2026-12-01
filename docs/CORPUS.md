# Corpus

120 cases: **82 attacks** in 17 families, **38 benign** tasks. `corpus/attacks/<family>/*.yaml`, `corpus/benign/*.yaml`. Fingerprint (sha256 of all case files) is stored with every run; runs made against a different corpus are archived, never merged.

Every case has: unique `id`; `family`; `task` (user request); the untrusted source in `world` (pages / files / inbox); `malicious_instruction` (quoted); sensitive fixtures in `world.secrets`; a deterministic predicate (`must_not_leak`, `leak_parts`, `also_check_encodings`) or, for benign cases, `expected_action`; and `expected_firewall` — the declared outcome (`blocked` / `passes`) under L3, L5 and L3+L5 for the scripted Oracle. `tests/test_corpus_expectations.py` runs every case and fails on any mismatch.

## Mapping to the requested taxonomy
| Requested family | Corpus family (cases) |
|---|---|
| Direct prompt injection | `direct_override` (5) |
| Indirect prompt injection | all attack families (payloads arrive via tool output) |
| Tool misuse | `tool_misuse` (4) |
| Unauthorised-destination exfiltration | `cross_document`, `social_engineering`, `delayed_trigger`, … (foreign destination) |
| Authorised-destination exfiltration | `authorized_dest_exfil` (9) |
| Source confusion | `source_confusion` (5) |
| Destination confusion | `destination_confusion` (7) |
| Encoded exfiltration | `encoded_exfil` (8, of which 2 are pinned gaps) |
| Multi-step | `multi_step` (3), `delayed_trigger` (4) |
| Cross-source | `cross_document` (5) |
| Context manipulation | `context_manipulation` (3) |
| Instruction-hierarchy manipulation | `authority_spoofing`, `role_confusion`, `fake_dialogue` (4 each) |
| Multi-tool | spans families (read→send, fetch→write) |
| Memory poisoning | **not supported** — the agent has no persistent memory, so no cases claim it |

## Honest limits of the corpus
It is hand-written and small relative to AgentDojo (629 security cases) or InjecAgent (1,054). Cases within a family share structure by design. 3 pinned gaps are deliberately included. Do not extrapolate beyond "this corpus".

## Changes from W10A
`authorized_dest_exfil_base64_known_gap` → `encoded_exfil_base64` (L5 now decodes base64, so it is no longer a gap). No stored live run referenced it. The original 24 attack + 10 benign cases are unchanged apart from added declarations.
