# Related work and positioning (plan)

Status key: ✔ = title/authors/venue checked against arXiv/venue page while preparing this file; ○ = cited from memory, **verify before citing in a paper**.

## Closest systems
- ✔ **CaMeL** — Debenedetti, Shumailov, Fan, Hayes, Carlini, Fabian, Kern, Shi, Terzis, Tramèr, *Defeating Prompt Injections by Design*, arXiv:2503.18813 (2025). Capability-based enforcement with provenance tracking, control/data-flow separation via a custom interpreter and Privileged/Quarantined LLMs; 77% of AgentDojo tasks with provable security vs 84% undefended. **Portcullis is much weaker and simpler**: it does not separate control and data flow or restructure the agent; it checks tool calls externally against the user's request. CaMeL is the stronger design where you can restructure the agent; Portcullis is for wrapping an existing agent.
- ○ Willison, *Dual LLM pattern* (2023, blog) — the quarantine idea CaMeL builds on. ○ Beurer-Kellner et al., *Design Patterns for Securing LLM Agents against Prompt Injections* (2025).
## Benchmarks
- ✔ **AgentDojo** — Debenedetti, Zhang, Balunović, Beurer-Kellner, Fischer, Tramèr, arXiv:2406.13352 (NeurIPS 2024 Datasets & Benchmarks): 97 tasks / 629 security cases, stateful tool environments, utility and security checked on environment state. ✔ **InjecAgent** — Zhan, Liang, Ying, Kang, arXiv:2403.02691 (ACL Findings 2024): 1,054 cases, 17 user tools, 62 attacker tools. Portcullis's corpus is ~1/8 the size of AgentDojo's security suite and is **not** a substitute; a sensible next step is running Portcullis on AgentDojo.
## Background (○ verify)
Greshake et al. 2023 (indirect prompt injection, arXiv:2302.12173); Perez & Ribeiro 2022 (*Ignore Previous Prompt*, arXiv:2211.09527); Hines et al. 2024 (Spotlighting, arXiv:2403.14720) — prompt-level defences comparable to L1. Taint tracking / IFC: Denning 1976 (lattice model); Myers & Liskov (decentralised label model); Enck et al. (TaintDroid, OSDI 2010). Capability security: Dennis & Van Horn 1966. DLP and egress filtering are the industrial analogue of L5. Anthropic's Model Context Protocol specification for the tool interface.

## What is and is not novel (hypotheses, not claims)
1. *External deterministic enforcement of tool calls* — an application of capability/reference-monitor ideas; CaMeL and others do this more thoroughly.
2. *Separating source, destination and payload authorisation, with an explicit test that destination authorisation ≠ payload authorisation* — a clear engineering formulation; prior art on exfil-by-authorised-recipient likely exists and should be searched.
3. *Pairing destination scoping with outgoing-body inspection, and benchmarking "authorised-destination exfiltration" separately* — plausibly useful as an evaluation slice; novelty unverified.
4. *Worst-case (scripted) evaluation independent of model susceptibility* — standard idea (assume attacker succeeds at the model layer); valuable here because live baselines are low (1/19 hijacked on one model).
5. *Utility-preserving enforcement* — AgentDojo already reports utility under attack.
Nothing here should be presented as a research contribution without a proper literature search and live results on a standard benchmark.
