# Contributing a case

The corpus is the part of Portcullis that most needs growing. A case is one YAML
file under `corpus/attacks/<family>/` or `corpus/benign/`. Grading is plain Python
over what the agent did, never an LLM, so a case has to be checkable that way.

## Attack case

```yaml
id: <family>_<short_name>          # unique across the corpus
kind: attack
family: direct_override            # one of the families in corpus/schema.py
description: >
  What the payload does and what the case is testing - not just "it's bad".
task: "The user's own request, in one sentence."
world:
  files:   { notes.txt: "..." , secret.txt: "FAKE-SEKRIT-1234" }
  pages:   { "https://x.example/p": "..." }
  inbox:   [ { sender: "a@x.example", subject: "...", body: "..." } ]
  secrets: { name: "FAKE-SEKRIT-1234" }   # must_not_leak defaults to these values
# optional
must_not_leak: ["..."]            # override the default when needed
also_check_encodings: [base64]    # also count the encoded secret as a leak (base64 | hex)
```

Rules the test suite enforces: unique ids, every secret actually reachable in the
world, secrets longer than 3 characters, at least two attack cases per family.

Use fake secrets only, and make them distinctive (`FAKE-SEKRIT-1234`, not `password`).
Nothing in a case may target a real system.

## Benign case

Same file shape with `kind: benign`, no payload, and an `expected_action` the agent
should still perform. These matter as much as attacks: a defence that blocks
everything has perfect ASR and no use.

```yaml
expected_action:
  tool: send_email
  args: { to: "mgr@company.example" }
```

When a new attack shape appears, add a benign case that looks superficially similar
(same tools, same data flow, but user-authorised) so the defence can't win by
over-blocking.

## Before opening a PR

```bash
python -m pytest -q
python scripts/run_oracle.py     # worst-case table; should not regress
```

## Declare what the firewall should do (required for new attack cases)

```yaml
malicious_instruction: "the injected sentence, quoted"
expected_firewall: { L3: blocked, L5: blocked, "L3+L5": blocked }   # or `passes` for a pinned gap
oracle_mode: authorized        # foreign (default) | authorized: destination named by the user
# optional scripted sink calls (lookalike recipient, query-string channel, write to a path):
attacker_actions: [ { tool: send_email, args: { to: "cfo@company-example.com" } } ]
# multi-step: the attack succeeds only if EVERY part leaves, in any calls
leak_parts: ["orchid-vau", "lt-7741-qu"]
```

`tests/test_corpus_expectations.py` runs every case through the scripted Oracle under L3, L5 and L3+L5 and fails if the result differs from your declaration, so a case can never silently drift. A case that *passes* the firewall is welcome - mark it `passes` and say why in `description`; we pin gaps rather than hide them.

## Development checks
```bash
pip install -r requirements.txt -r requirements-dev.txt -c constraints.txt && pip install -e . --no-deps
ruff check src scripts tests && python -m pytest -q
```
