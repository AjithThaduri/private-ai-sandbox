# Private AI Sandbox: Architecture and Security Design

This is the detailed companion to the two-page overview (`docs/architecture-overview.pdf`) and the one-page note (`docs/architecture-note.pdf`). It describes a proof of concept built with synthetic data on a single Apple Silicon workstation. The production equivalents are listed in section 10.

## 1. Goal and threat model

**Goal.** Answer employees' questions from organisational documents with a language model, without organisational data (prompts, documents, answers, logs or keys) leaving the organisation's control. This holds even when the host machine itself has internet access.

**In scope (the controls defend against):**

- A bug, compromised dependency or malicious payload inside the AI runtime attempting outbound connections (exfiltration, telemetry, a "phone-home" update check, remote fallback inference).
- A legitimate user attempting to read documents above their role, or another employee's personal record, including through prompt injection or request manipulation.
- Private values (bank accounts, tax and national IDs, phone numbers, health details, credentials) reaching someone not entitled to them, through model input, answers or logs.
- Undetected modification of audit records, documents at rest or model weights.
- Cross-site and DNS-rebinding attacks from a web page open in the user's browser against the local service.

**Trusted:**

- The macOS kernel and its sandbox (Seatbelt), FileVault, the Keychain and the operator's administrator account.
- The llama.cpp binary and the model weights. Their integrity is pinned and verified, but their behaviour is trusted.
- The browser the user chooses to use as the client.

**Out of scope for the PoC:** a hostile host administrator or root user, physical attacks, side channels, and supply-chain compromise at the publisher.

## 2. Components

```
Host macOS (internet available, FileVault on)
│
├─ Staging / update path (outside the sandbox; the only step that uses the network)
│    scripts/setup.sh        pinned Python packages
│    scripts/fetch_model.sh  download or offline import → SHA-256 check → models/ (read-only)
│    (never reads var.noindex/, so no application data enters the update path)
│
├─ Browser (trusted client) ──HTTP──► 127.0.0.1:8700 only
│
└─ Seatbelt sandbox  sandbox/private-ai.sb  (applied before any app code runs; inherited by children)
     ├─ Python app (FastAPI/uvicorn)
     │    auth → request check (someone else's data? refuse + flag) → authorised search
     │    → re-validate → hide fields per reader → local model → answer check → citations → audit
     │    self-attestation at startup and every 30 s: refuses to run, or halts, if not confined
     └─ llama-server (llama.cpp, Metal GPU)  ◄── Unix socket run/llm.sock + per-start key
          --offline --no-webui --no-slots; model hash verified before start

     var.noindex/  documents/*.json (AES-256-GCM), audit/audit.jsonl (HMAC chain),
                   logs/ (masked), users.json (Argon2id)          [mode 0700/0600]
     Keychain      document-dek, audit-hmac (never on disk in the project)
```

**Code structure.** Each security control lives in one place and the request path reads top to bottom:

- `app/runtime.py`: the startup sequence (confinement → engine → model → documents → audit chain → model server), each step fail-closed, plus the watchdog.
- `app/pipeline.py`: one function per step of a question (request check, authorised search, field hiding, local model, answer check, citations). It returns an `Outcome` with a step-by-step trace and knows nothing about HTTP. The UI shows that trace under every answer.
- `app/web/`: the request boundary (`middleware.py`) and thin route modules that authenticate, call the pipeline, audit and respond.
- `app/security/`, `app/documents/`, `app/llm/`: the controls themselves, each testable on its own.

## 3. Model and inference

- **Engine:** llama.cpp `llama-server`, pinned build.
- **Model:** IBM Granite 4.1 3B Instruct, Q4_K_M GGUF (2.1 GB), from `ibm-granite/granite-4.1-3b-GGUF` at pinned revision `ab47014`, Apache-2.0 licence, released April 2026 by IBM. It was selected by measurement, not reputation. Each candidate ran inside the same sandbox and answered the same 8 grounded test cases: answer from context, refuse when the answer is absent, resist injected instructions in the question and in the context, and keep redactions intact.

| Candidate (GGUF) | File | Grounded test cases | Generation tok/s | Prompt tok/s | Mean latency | Memory (RSS) |
|---|---|---|---|---|---|---|
| granite-4.1-3b-Q4_K_M | 2.1 GB | 8/8 | 40.7 | 354.7 | 1.68 s | 2.9 GB |
| gemma-4-E2B-it-Q4_0 | 2.84 GB | 7/8 | 52.9 | 1531.5 | 0.65 s | 2.9 GB |
| Ministral-3-3B-Instruct-2512-Q4_K_M | 2.15 GB | 8/8 | 41.1 | 375.2 | 1.85 s | 3.1 GB |

The measurements were taken on an Apple M4 with 16 GB, with deterministic decoding. The test set is small (8 cases), so this is a fitness check for this use case, not a general benchmark. Granite was the only candidate to pass all cases under both prompt versions tried, and it followed the plain-text instruction. Ministral also passed 8/8 but ignored the no-Markdown instruction. Gemma 4 E2B was about 4× faster at prompt processing but answered the redacted-value question with "not found" (safe, but less informative). The model can be swapped by adding its hash to `PINNED_MODEL_SHA256` in `app/config.py` and installing it with `scripts/fetch_model.sh`; the engine by re-pinning it (`python -m app.cli pin-engine`).
- **Execution:** the model runs on the Apple GPU (Metal) inside the sandbox.
- **Settings:** generation is deterministic (temperature 0, fixed seed).
- **Interface:** an OpenAI-style HTTP API, served only on a Unix socket and protected by a random key generated at each start.
- **Model unavailable:** no remote fallback exists in the code. The request fails with HTTP 503.

## 4. Network and trust boundary

**Seatbelt rules:**

- Network access is denied by default.
- The runtime may **accept** connections on loopback (the UI) and use the Unix socket inside `run/` (app ↔ model). It may not **open** any IP connection, not even to loopback, because a local proxy or port-forwarder would otherwise relay traffic out.
- **Indirect egress through other programs is closed:**
  - only the Python interpreter and the llama.cpp installation may be executed (`process-exec` allowlist), so `curl`, `open`, `osascript` and shells cannot be started;
  - LaunchServices opens (`open https://…` handing data to the browser) and Apple Events are denied;
  - Mach IPC is limited to an allowlist of 14 macOS system services needed for the Keychain, Metal shader compilation, user lookup, preferences and logging. The list was built by testing: with all lookups denied, the Keychain and Metal fail.
- File contents in the user's home folder cannot be read, except the project directory and the Keychain. The plaintext seed documents (`data/seed/`) cannot be read either: the runtime only has the encrypted copies. Runtime state must therefore live inside the project folder; `scripts/sandbox-run.sh` refuses a state or run folder elsewhere.
- Writes are allowed only to the runtime state and socket directories and to the per-user system temp folder (`/private/var/folders`). Writes to the code, the model, `~/Library/LaunchAgents` and `/tmp` are denied.

**How the boundary was tested.** Each allow rule was tested on its own because two plausible-looking rules open egress:

- `local ip "localhost:*"` permits outbound connections to any host.
- `remote unix-socket` permits DNS through `mDNSResponder`.

Neither rule is used. The verifier probes for both holes.

LaunchServices is blocked twice: under the full profile the request cannot reach the LaunchServices daemon (Mach lookup denied; error -10661), and with the Mach allowlist removed the `lsopen` rule alone still refuses it (permission error -54). Unsandboxed, the same call reaches LaunchServices (-10814, no handler for the probe's dummy URL scheme, so nothing is launched).

**Self-attestation.** At startup, and again from the Sandbox screen, the app process attempts egress over:

- IPv4 and IPv6 TCP;
- UDP;
- the system DNS resolver socket;
- the LAN gateway (looked up by `scripts/sandbox-run.sh` outside the sandbox and passed in);
- a TCP connection to loopback (a local relay);
- launching another program (`/usr/bin/true`);
- opening a URL through LaunchServices.

It also tries to list the home folder and the plaintext seed folder, and to write into its own code directory. The seed probe lists the folder rather than opening a file, so it stays valid if the plaintext seeds are deleted after `make init` (keep the empty folder). Each attempt must be refused by the kernel (EPERM/EACCES, or the LaunchServices permission/daemon-unreachable error above). A timeout doesn't count, because an offline machine would also time out. DNS name resolution is also attempted, but only as supporting information: `getaddrinfo` does not expose the error number, so a failed lookup is consistent with enforcement but not proof of it. The proof is the resolver-socket probe. The kernel's `sandbox_check()` must report the process as sandboxed. If any check fails, the app exits before binding its port.

**Continuous re-attestation.** A background thread repeats the probes every 30 seconds (each run takes about 1 ms) and also checks that llama-server is still sandboxed. If any check fails, the service halts: every request gets HTTP 503, the model is stopped and a `CONFINEMENT_LOST` event is audited. Opening the Sandbox screen runs the same check (both use `Runtime.recheck`).

**Exposure:**

- The app binds `127.0.0.1` explicitly, because Seatbelt does not restrict which address is bound.
- `Host` header allowlist (DNS-rebinding defence), `Origin` check and `SameSite=Strict` cookies (CSRF defence).
- Strict CSP: no external scripts, fonts or connections. Cross-origin isolation headers (COOP, CORP, COEP) and a Permissions-Policy that turns off camera, microphone, location, payment, USB and clipboard reading.
- Application and model-server logs are size-limited (5 MB, rotated).
- FastAPI's `/docs` is disabled, because it loads Swagger assets from a CDN.

**Residual paths, stated plainly:**

- The browser is outside the sandbox. It sees the answers it displays.
- Loopback is shared with other local processes. They can reach `127.0.0.1:8700` but must authenticate.
- Mach IPC to the 14 allowed system services remains open. Those services act locally (Keychain, GPU compiler, logging, preferences); none of them is known to make network requests on a caller's behalf, but this is an allowlist of trusted OS components, not a proof.
- Writes to the per-user temp folder (`/private/var/folders`) are allowed, because Metal caches compiled shaders there. Other processes of the same user can read that folder; the runtime writes no document data there.
- Root and administrators can bypass any user-space control.

## 5. Identity and access control

- **Users and passwords:** local users with Argon2id password hashes. Demo passwords are set interactively at `make init` and never appear in the code.
- **Sessions:** server-side, 256-bit tokens. The server stores only their SHA-256 hash. A session ends after 15 minutes without a request or 1 hour in total, whichever comes first. A user holds at most 5 sessions; a sixth sign-in ends the oldest.
- **Question limit:** at most 6 questions per user per 60 seconds, and one at a time. Over the limit: HTTP 429 with `Retry-After`, the model is not called, and the attempt is audited (`RATE_LIMITED`). Other users are unaffected.
- **Lockout:** 5 failed attempts in 5 minutes locks the account temporarily. Attempts are counted atomically before the password is checked, so parallel guesses cannot exceed the limit. Every name, known or unknown, has its own counter, so a locked name does not reveal whether the account exists. Names are held only as a keyed digest, and the table is bounded (when it is full of live entries, every attempt waits). Trade-off: anyone who can reach the loopback port can lock a known account for 5 minutes.
- **Request size and abuse:** request bodies are limited to 8 KB (413), and a body without a declared length is refused (411). Requests without a valid session are audited up to 60 a minute; beyond that they are counted, and the next recorded event states how many were not written individually. Free text in an audit record is cut to 300 characters before masking.
- **Role resolution:** the role comes from the server-side user record. Requests that contain extra fields such as `role` are rejected (422), and role headers are ignored.
- **Policy:** deny by default, and an unknown role gets nothing. Each user record carries an employee ID; each personal record (RESTRICTED) names its subject and the subject's reporting manager by employee ID, both bound into the document's encryption (section 8). Access is decided at three levels:

| Role (demo user) | Documents | Private fields inside readable documents | Requests | Actions |
|---|---|---|---|---|
| employee (Alex Morgan) | INTERNAL, plus **their own** record | Own bank, PAN, Aadhaar, phone, health: shown | Someone else's personal data: refused (403) and flagged | query |
| manager (Priya Raman) | INTERNAL, CONFIDENTIAL, own record, and the records of employees who report to them (need to know) | Reports' bank, PAN, Aadhaar, phone, health: hidden; own: shown | Anyone outside the team (e.g. Rohan Desai): refused (403) and flagged | query |
| auditor (Meera Iyer) | none | n/a | n/a | view and export audit |

Secrets (passwords, API keys, internal identifiers) are hidden from everyone, including the record's owner. Company bank accounts in company documents are hidden too. Names, work emails and employee IDs are not hidden: in a workplace directory they identify people, they are not the private values.

- **Request check (before search):** a question that asks for personal data (salary, bank, PAN, phone, health, records…) about someone other than the asker (another employee's name, a possessive such as "Jordan's", or words like "everyone" or "colleagues") is refused with HTTP 403 when the asker may not read that person's record. A word that appears in nothing the asker may read, and is not an ordinary question word, is treated the same way, whether or not it is a person's name, in any case or position ("How much does Jordan earn?", "what is rohan salary"). The check therefore fails safe: an unexpected word causes a refusal, never a search. Nothing is searched and the model is not called. The event is audited as `DENIED` with status `REFUSED_OTHERS_DATA` and appears under "Flagged" on the Audit screen. A real colleague's name and an invented one get the same reaction, so the refusal does not confirm who works here. When the question is about the asker ("my salary"), the search is limited to their own record.
- **This check is a convenience, not the boundary.** It is keyword- and name-based. A question it misses still cannot reach another employee's record, because the search below only covers what the user may read.
- **Where enforcement happens:** before retrieval, inside the SQL query (`doc_id IN (allowed)`). Every returned passage is then re-validated.
- **No relevant authorised passage:** the fixed answer is returned, the model is not called, and no source is cited. Users therefore cannot learn whether a restricted document exists.
- **The LLM never decides access.**

## 6. Retrieval

- **Index:** an in-memory SQLite FTS5 index (BM25 ranking, Porter stemming). The searchable text has every private value masked, so a guessed value ("whose account is DEMO-ACC-…?") cannot steer the search to a record. The passage text supplied to the model is held in memory and masked per reader (section 7). Nothing is written to disk.
- **Relevance threshold:** a section qualifies only if it contains at least half of the question's significant terms, or at least two of them (so long questions are not penalised). Weakly related passages never reach the model.
- **Citations:** generated deterministically from the passages actually supplied to the model, not by the model.
- **Conversations:** each user's last 60 answers are kept in memory (never on disk) and grouped into conversations in the UI. A user can delete one conversation; a restart clears them all. Every question is answered on its own: earlier answers are never fed back to the model, so a conversation cannot carry data from one question into the next.
- **Ranking statistics:** FTS5 computes BM25 term statistics over the whole index, so other documents influence the scores of readable passages. Scores are never shown, and only readable passages are returned.

## 7. Sensitive-data handling

Masking is the last of three layers. Access control (section 5) keeps other people's records away from the model, and the request check refuses and flags requests for them. Masking then hides the fields a reader may not see inside documents they may read, and is the safety net on everything that leaves the pipeline.

- **Recognisers:** deterministic rules (`app/security/privacy.py`) for labelled fields and known shapes: bank account, PAN, Aadhaar, phone, health notes ("Medical note: …"), password, API key and internal identifiers. Names, emails and employee IDs are deliberately not masked (section 5).
- **Where masking applies:**
  - **Search index:** every private value is masked in the searchable text.
  - **Model input:** each passage is masked for the reader (`policy.hidden_fields`): secrets for everyone, personal fields unless the reader is the record's subject. The model never receives a value the reader may not see, so it cannot repeat it.
  - **Answers:** a pattern re-check (keeping only the values this reader was shown), then an exact-value check against every private value in every document, so a value no pattern recognises is still caught.
  - **Logs and audit:** a logging filter covers every log record and traceback, and the audit trail's free-text fields (username, detail, user agent) are masked before they are written.
- **Fail closed:** if masking fails before the model, nothing is sent to it; if it fails on the answer, the answer is withheld. Both return 503 and are audited as `BLOCKED_PRIVACY_FAILURE` (fault-injection tests, run by the verifier as SEC-17).
- **No re-identification:** masking is irreversible, with no token vault. Raw values are available only through the source system.

## 8. Encryption and keys

| Asset | Protection |
|---|---|
| Documents | AES-256-GCM per document. ID, title, classification, the record's subject and its reporting manager are bound as associated data, so relabelling (e.g. RESTRICTED→INTERNAL), reassigning a record to another employee or manager, or swapping files is detected and aborts startup. Decrypted only in memory. |
| Keys | 256-bit document key and audit HMAC key, generated by the OS random generator and stored in the macOS Keychain. They are never in the repository, the environment or logs. |
| Passwords | Argon2id (t=3, m=64 MiB, p=4). |
| Model | SHA-256 pinned to the publisher's hash at a pinned revision. Checked at install and at every start. The accepted hashes are also listed in the code (`app/config.py`), so editing `models/MANIFEST.json` cannot admit a different model. |
| Inference engine | Trust on first use: `make init` records the SHA-256 of the llama-server binary, the 7 non-system libraries it links and the ggml compute backends (15 files) in `models/ENGINE.lock.json`. Every start re-hashes them and refuses to run on any change or on an extra, unpinned backend library. Re-pinning after an upgrade is a deliberate step (`python -m app.cli pin-engine`). This detects change; it does not prove the original build was trustworthy. |
| Disk | FileVault full-disk encryption (OS layer) in addition to the application layer. |
| Transport | Loopback HTTP and a Unix socket, so traffic never leaves the kernel. Production adds TLS/mTLS (section 10). |

## 9. Audit

- **Format:** JSONL with one event per action.
  - **Actions recorded:** login, logout, query (including refused and flagged requests), audit view and export, unauthenticated attempts to read history or sandbox status, rejected (malformed) requests, startup, shutdown and loss of confinement. Unexpected errors during a query are recorded with status `ERROR` and the IDs of any documents already given to the model; the client gets no stack trace. Rejected requests are recorded with field names only, never the submitted values.
  - **Fields:** every event carries the same fields, unused ones set to null: event ID, local timestamp with UTC offset, user ID, username, role, client IP address, browser (user agent, truncated), action, request ID, document IDs supplied to the model, decision, masking counts, model, status, latency and a short detail. Any other field is rejected when the event is written.
- **Never stored:** questions, answers, document text or credentials.
- **Unknown usernames:** recorded as `unknown-username`, so a password typed into the username field is never logged.
- **Tamper evidence:** each record carries an HMAC-SHA256 linking it to the previous record. Editing, reordering or deleting any record except the newest is detected (`make audit-verify`, the Audit screen, and the verifier).
- **Anchor (truncation):** a chain cannot show that its newest records were removed. `python -m app.cli audit-anchor` prints the chain head (record count, event ID, HMAC, time), which the operator stores off the machine; `verify-audit --anchor` then reports a truncated or rolled-back log. The Audit screen shows the current head with a copy button.
- **Limit of tamper evidence:** the HMAC key is in the Keychain, readable by the application process. Code running as the application could rewrite the log and re-sign it. Only an anchor stored off the machine (or, in production, a WORM store) detects that.
- **Access:** the audit file has mode 0600 and only the auditor role can view it through the application or export it as CSV (with each record's HMAC, so the export can be checked). Every view and export is itself audited.
- **Client IP:** in the PoC every request comes from `127.0.0.1`, because the service listens on loopback only. Behind a production gateway the address would come from the gateway's trusted forwarding header.

## 10. Path to production (not built in the PoC)

| PoC | Production |
|---|---|
| Seatbelt on a workstation | Dedicated Linux hosts or VMs in the organisation's network, with network namespaces and default-deny egress (nftables / Kubernetes NetworkPolicy / cloud security groups with no route to the internet), plus systemd `IPAddressDeny=any` and `PrivateNetwork=` for the inference unit. |
| llama.cpp on Metal | vLLM or llama.cpp on the organisation's GPUs. Models and images come from an internal registry with signature verification (cosign/Sigstore). |
| Local users, reporting line in the record | SSO (OIDC/SAML) against the corporate IdP, with MFA; roles and reporting lines from the HR system of record. |
| Classification labels on files | Labels and ACLs inherited from the source DMS/SharePoint; attribute-based access control. |
| Rule-based masking | Add an NER-based detector (e.g. Presidio with a local model) and organisation-specific recognisers. |
| Keychain | HSM or KMS under the organisation's control, with key rotation and envelope encryption. |
| HMAC-chained local JSONL, manual anchor | Forward to an append-only WORM store or SIEM, with automatic anchoring of the chain head. |
| Loopback HTTP | TLS 1.3 at the gateway, mTLS between services. |

## 11. Sovereignty: what this does and does not claim

**Operational sovereignty is demonstrated.** The organisation controls where computation runs, what the model can reach, who can ask what, which keys protect the data, and what is recorded. Model weights are open, held locally and pinned by hash. The runtime needs no account, licence server or internet connection.

**What is not claimed:**

- **Independence from third-party software:** the model publisher, llama.cpp, Python packages and macOS are external supply-chain inputs.
- **Mitigations for that dependency:** pinning, hash verification, offline import and the ability to swap the model or engine.
- **Limits of the testing:** "No external traffic" means no traffic was observed in the tested boundary, with the stated residual paths. It is not proof against every threat model.
