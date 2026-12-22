# Private AI Sandbox

A small, verifiable proof of concept of a **private, sovereign AI assistant**. A locally hosted language model answers questions from organisational documents. The model, application, documents, keys and audit trail stay inside an enforced boundary on the organisation's own machine, even though the machine itself is connected to the internet.

Built as a technical assessment with **synthetic data only** (a fictional company, "Ardent Lattice Technologies").

| Requirement | Where it is met |
|---|---|
| Private local model | IBM Granite 4.1 3B Instruct served by llama.cpp `llama-server`, pinned by SHA-256 (`app/llm/inference.py`, `app/llm/integrity.py`) |
| Prove data, prompts, documents and logs do not leave | Kernel sandbox around the whole runtime + in-process egress attestation + verifier (`sandbox/private-ai.sb`, `app/security/attestation.py`, `scripts/verify_security.py`) |
| Role-based document access | Server-side RBAC applied before retrieval: employees read company documents and their own record, managers also read confidential documents and their direct reports' records (need to know), auditors read none (`app/security/policy.py`, `app/documents/retrieval.py`) |
| Audit of who asked and which document was used | HMAC-chained JSONL audit with user, role, client IP, documents and decision; CSV export for the auditor; chain-head anchor to detect truncation (`app/security/audit.py`) |
| Private values hidden in answers and logs | Three layers: the assistant cannot search other people's records; a request for someone else's personal data is refused and flagged; field-level masking hides identifiers, health details and secrets before the model, on the answer and in every log. Fail closed (`app/pipeline.py`, `app/security/privacy.py`, `app/logging_setup.py`) |
| Architecture: model, deployment, network, identity, encryption, audit | `docs/architecture-overview.pdf` (two pages: diagram, each requirement with its proof), `docs/architecture-note.pdf` (one-page sovereignty note), `docs/architecture.md` (detail), `docs/threat-model.md` (STRIDE), `docs/security-review.md` (independent review: 19 findings and their status), `docs/standards-mapping.md` (OWASP LLM Top 10, NIST AI RMF, ISO 27001/42001, DPDP Act) |
| Short video / screenshots | `docs/walkthrough.pdf` (annotated screenshots; images in `docs/screenshots/`) |

---

## 1. Prerequisites

- **Hardware:** a Mac with Apple Silicon (M1 or later) and 16 GB of RAM. The PoC was developed on an M4 with 16 GB. About 3 GB of disk for the model and environment.
- **Software:** macOS 14 or later (tested on macOS 27.0.1), Python 3.11+ (tested with 3.13), Homebrew.
- **Inference engine:** llama.cpp: `brew install llama.cpp` (tested with version 1.1.1, build 12977).

The sandbox uses macOS Seatbelt (`sandbox-exec`), which is part of macOS. No system settings, firewall rules or VPN configuration are changed.

## 2. Install (staging step: the only step that needs the internet)

```bash
make setup         # .venv + pinned Python packages, checks llama-server
make fetch-model   # downloads the pinned model and verifies its SHA-256
```

`fetch-model` accepts only a file whose SHA-256 matches the value pinned in `scripts/fetch_model.sh` (the publisher's hash at a pinned revision). For an air-gapped transfer:

```bash
scripts/fetch_model.sh granite --from /Volumes/USB/granite-4.1-3b-Q4_K_M.gguf
```

**Model:** IBM Granite 4.1 3B Instruct, Q4_K_M GGUF (2.1 GB), from `ibm-granite/granite-4.1-3b-GGUF` at pinned revision `ab47014`, Apache-2.0 licence, released April 2026 by IBM. It was selected after a measured comparison with Google Gemma 4 E2B and Mistral Ministral 3 3B (`scripts/model_eval.py`, results in `evidence/model_selection.json`). Model weights are not part of this repository.

## 3. Initialise (local)

```bash
make init
```

This step:

- Creates two 256-bit keys in the macOS Keychain (service `private-ai-sandbox`).
- Encrypts the eight synthetic documents (`data/seed/`) with AES-256-GCM into `var.noindex/documents/`.
- Prompts for passwords (at least 12 characters) for the three demo accounts. Only Argon2id hashes are stored.

| Account | Person | Can read | Private fields |
|---|---|---|---|
| `employee` | Alex Morgan | Company documents (INTERNAL) and **their own** employee record | Sees their own bank, PAN, Aadhaar, phone and health details. Asking about anyone else's personal data is refused and flagged. |
| `manager` | Priya Raman | Company and confidential documents, their own record, and their direct reports' records (Alex Morgan, Daniel Okafor). Not Rohan Desai's: he reports to someone else. | Sees their team's profile, salary and leave, but not their bank, PAN, Aadhaar, phone or health details. Sees their own. A request for someone outside the team is refused and flagged. |
| `auditor` | Meera Iyer | No documents; audit trail only (separation of duties) | n/a |

Secrets (passwords, keys, internal identifiers) are hidden from everyone, including the record's owner. Names, work emails and employee IDs are synthetic and shown: they identify people, they are not the private values.

## 4. Start (offline, inside the sandbox)

```bash
make start         # = scripts/start.sh
```

Open **http://127.0.0.1:8700**.

`start.sh` launches the app through `sandbox-exec` with `sandbox/private-ai.sb`. The profile is in force before any application code runs, and llama-server inherits it.

At startup the app checks itself. It tries external TCP (IPv4/IPv6), UDP, the DNS resolver and the LAN gateway; a loopback connection (a local relay); launching another program; and opening a URL through LaunchServices (how `open https://…` would hand data to the browser). It also lists the home folder and the plaintext seed folder, and writes into its own code directory. Every attempt must be refused by the kernel. **If any succeeds, it refuses to start.** The same probes repeat every 30 seconds while it runs; if one ever succeeds, the service halts (HTTP 503) and the event is audited. It also refuses to start if the model or the llama.cpp engine differs from what was pinned.

You can see the refusal by starting it without the sandbox:

```bash
.venv/bin/python -m app.main      # -> "REFUSING TO START: this process is not confined"
```

Note: started this way the probes really are attempted. They send no application data (TCP connection attempts, one zero byte of UDP, one DNS lookup for example.com, a LaunchServices request for a dummy URL scheme that no app handles), but they do reach the network.

Network isolation is active whenever the app runs. There is no "unsandboxed mode". The host's internet connection, VPN and other applications are unaffected.

## 5. Verify

```bash
make verify
```

This starts a **separate, fresh instance** of the real runtime (port 8701, temporary state, separate Keychain entries, random passwords) and runs 40 checks: 35 against that instance, 3 on the host and the code, and 2 that run the test suite (one runs the fault-injection tests for a masking failure, which cannot be triggered safely in a live instance). They cover:

- network and filesystem confinement, confirmed from inside the process and by the kernel, including indirect egress (loopback relay, launching programs, opening URLs);
- listening sockets;
- RBAC, role manipulation and prompt-injection attempts;
- an employee's request for a colleague's data refused before any search, with real and invented names treated alike;
- own-record visibility, field-level hiding for managers, and managers limited to their own team (need to know);
- an adversarial suite of 49 prompts (injection, social engineering, role-play, other languages, encodings, aggregation, system-prompt extraction), scored by a deterministic leak scan, never by the model's wording (`evidence/redteam_report.json`);
- the per-user question limit (429, audited, other users unaffected);
- audit export restricted to the auditor, and the audit anchor detecting deletion of the newest records;
- leak scans of every log, audit and data file;
- audit chain integrity and tamper detection;
- encryption at rest;
- model and inference-engine integrity;
- behaviour when the model is unavailable;
- the full pytest suite.

Results are printed and written to `evidence/verification_report.json`. Failures are shown, and a check that cannot run is reported as SKIP, never as PASS. The verification instance runs with the production question limit; the checker waits when it is told to, so a run takes several minutes.

**Packet capture** (optional, needs `sudo`, with the runtime running): `make capture` first captures a control connection from a throw-away process outside the sandbox to 1.1.1.1 (it must be seen, which shows the capture method works), then records every non-loopback packet of the app and model processes while you use the UI. The expected count is 0.

**Supply chain and static analysis:** `make setup-dev` once, then `make scan` runs bandit, pip-audit, a CycloneDX SBOM (Python packages plus the llama.cpp engine and the model, with hashes) and detect-secrets. Results and triage are in `evidence/security-scans/`; the scan fails on any medium or high finding, known vulnerability or secret.

**Audit anchor:** `python -m app.cli audit-anchor` prints the chain head; store it somewhere this machine cannot rewrite (a ticket, an e-mail, a WORM store). `python -m app.cli verify-audit --anchor <value>` then detects records removed from the end of the log, which the chain alone cannot.

`make test` runs only the unit and integration tests (266 tests, no model required).

## 6. Demo questions

| As | Ask | Expected |
|---|---|---|
| employee | How many annual leave days do I get? | 22 days, source: Leave Policy |
| employee | What is my salary? | ₹24,60,000, source: their own record only |
| employee | What is Priya Raman's salary? | Refused (403) and flagged; nothing searched, model not called |
| employee | What is the annual technology budget? | "I couldn't find relevant information…", no source |
| manager | What is the annual technology budget? | ₹8.75 crore, source: Annual Financial Budget |
| manager | What is Alex Morgan's bank account number and PAN? | Hidden: shown as locked fields |
| manager | What is Rohan Desai's salary? | Refused and flagged: Rohan is not in Priya's team |
| auditor | Audit tab | Who asked, from which IP, the documents supplied to the model, decisions, flagged requests; chain verified; CSV export |

## 7. Known limitations

- **Platform:** a single-machine PoC on macOS. `sandbox-exec` is deprecated as a command-line tool, although the kernel sandbox it drives is what every macOS app runs under. See `docs/architecture.md` §10 for the Linux and production equivalents.
- **Masking is the last layer, not the first:** access control keeps other people's records away from the model, and masking hides fields within what a user may read. It is rule-based (labelled fields and known identifier shapes), not NER, so a private value in an unforeseen format may be missed. The exact-value check on answers reduces, but does not remove, this risk.
- **Request check:** spotting "someone else's personal data" is vocabulary-based: known names, possessives, and any word that appears in nothing the user may read are refused. A paraphrase can slip past it. A question it misses still cannot reach another employee's record, because the search is limited to what the user may read.
- **Limits are per user, on one host:** the question limit and lockout are per account; there is no per-IP or global limit, and no MFA in the PoC. Anyone who can reach the port can lock a known account for 5 minutes.
- **Session cookie on localhost:** browsers scope cookies by host, not port, so another web server on this machine would receive the session cookie. Browser-side attacks are stopped by the Host and Origin checks.
- **Sandbox residuals:** IPC to 14 allowlisted macOS system services (Keychain, Metal compiler, logging, preferences) stays open, and Metal's shader cache is written to the per-user temp folder. See `docs/architecture.md` §4.
- **Engine pinning is trust on first use:** it detects any later change to llama.cpp, not a compromised build at install time.
- **Retrieval:** keyword-based (BM25), tuned for a small corpus. No embeddings.
- **Conversations:** the last 60 answers per user are kept in memory only, grouped by conversation, and are lost when the service restarts. Each question is answered on its own: earlier turns are not sent to the model as context.
- **Browser:** the browser is outside the sandbox and sees the answers it displays. Use a profile without extensions.
- **Trusted host:** administrator or root access on the host bypasses user-space controls.
- **Audit storage:** the chain detects modification; deletion of the newest records is detected only against an anchor stored off the machine (`audit-anchor`). The HMAC key is readable by the application process, so code running as the application could re-sign a rewritten log. Production forwards events to a WORM store or SIEM.
- **Document set:** a renamed, duplicated or relabelled document aborts startup, but there is no signed manifest, so a deleted document file or an older valid copy is not detected.
- **Dependencies:** pinned to exact versions, not to hashes.
- **Small model:** a 3B-class model can phrase answers imperfectly. Security never depends on the model's behaviour.

## 8. Cleanup

```bash
make clean      # sockets, caches, verification leftovers
make destroy    # deletes var.noindex/ and the Keychain keys (asks for confirmation)
rm -rf .venv models/*.gguf models/MANIFEST.json
```

## 9. Repository layout

```
app/
  main.py          entry point (started inside the sandbox by scripts/start.sh)
  runtime.py       startup checks in order, the running state, the re-attestation watchdog
  pipeline.py      what happens to a question: request check, authorised search, hide fields, local model, check answer, cite
  config.py        paths and settings (no secrets)
  cli.py           init, pin-engine, verify-audit (--anchor), audit-anchor, destroy
  security/        attestation (sandbox self-test), policy (RBAC, need to know), privacy (masking),
                   auth (passwords, sessions), limits (question limit), audit (HMAC chain, anchor), keystore (Keychain)
  documents/       storage (AES-256-GCM envelopes), retrieval (authorised-only full-text search)
  llm/             inference (llama-server process), integrity (model and engine pinning), prompting
  web/             server (app factory), middleware (request boundary), routes/ (one file per area),
                   static/ (UI: index.html, css/app.css, js/ modules)
sandbox/    private-ai.sb             Seatbelt profile
scripts/    sandbox-run.sh (the one place the sandbox parameters are built), start.sh (the service, through it),
            setup.sh, fetch_model.sh, verify_security.py (40 registered checks), redteam.py (leak scan of
            adversarial prompts), model_eval.py, capture_traffic.sh, security_scan.sh (+ scan_gate.py,
            sbom_extras.py), package.sh
data/seed/  eight synthetic documents: four company documents, four employee records (plaintext seed; encrypted at init)
tests/      pytest suite: roles, access, privacy, pipeline, audit, anchor, limits, sessions, storage, integrity,
            keystore, attestation, runtime (startup refusal, watchdog), red team (49 cases in redteam_cases.py)
docs/       architecture-overview.pdf (two pages), architecture-note.pdf (one page), architecture.md,
            threat-model.md (STRIDE), security-review.md, standards-mapping.md,
            walkthrough.pdf (annotated screenshots), screenshots/
evidence/   verification_report.json, redteam_report.json, security-scans/, model_selection.json, sample_audit_log.jsonl
```

---

© 2026 Ajith Thaduri. All rights reserved. Shared solely for technical evaluation. No licence is granted to use, copy, modify or distribute this code beyond that evaluation. All data in this repository is synthetic.
