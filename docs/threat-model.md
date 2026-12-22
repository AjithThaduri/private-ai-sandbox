# Threat Model (STRIDE)

Private AI Sandbox: a proof of concept on one Apple Silicon Mac, with synthetic data only. This page lists what is protected, who might attack it, what stops them, how each control is checked, and what is **not** stopped. Check IDs (`SEC-xx`, `RED-01`, ...) are produced by `scripts/verify_security.py` (`make verify`); the last recorded run is `evidence/verification_report.json` (40 checks, 40 PASS on 21 Dec 2026).

## 1. Assets

| Asset | Where | Why it matters |
|---|---|---|
| Documents (4 company, 3 personal records) | `var.noindex/documents/` (AES-256-GCM), plaintext only in memory | Confidential and personal data |
| Personal records | RESTRICTED documents, one per employee | Bank, PAN, Aadhaar, phone, health, salary |
| Prompts and answers | Memory only; never written to audit or logs | May contain private values |
| Keys | macOS Keychain: document key, audit HMAC key; per-start inference key in `run/` | Decrypt data; authenticate the audit chain |
| Audit trail | `var.noindex/audit/audit.jsonl` (HMAC chain) | Evidence of who asked what |
| Model and engine | `models/` (GGUF, hash pinned), llama.cpp binary (hash recorded) | Wrong model or engine means wrong or unsafe answers |
| User store and sessions | Argon2id hashes; SHA-256 of session tokens | Identity |

## 2. Trust boundaries

1. **Kernel sandbox (Seatbelt)** around the app and the model: no outbound IP, no program launch, no home-folder reads, writes only to state and socket folders.
2. **Loopback `127.0.0.1:8700`**: the only listener. Shared with other local processes, so every request must authenticate.
3. **Unix socket `run/llm.sock`**: app to model, protected by a per-start key. No TCP port for inference.
4. **Staging and update path**: outside the sandbox, the only step that uses the network. It never reads application data.
5. **Browser**: outside the sandbox. It sees whatever answers it displays.

## 3. Actors

| Actor | Assumed capability |
|---|---|
| Employee | Valid login, can ask questions, may try to read above their role |
| Manager | Reads own record and direct reports' records *(new: relationship-based)*; may try to read others |
| Auditor | Reads the audit trail only; never documents |
| Malicious insider | Any of the above, plus tampering with files they can reach |
| Compromised dependency or engine | Code running inside the sandbox, trying to send data out or reach other processes |
| Malicious web page | Script in the user's browser, calling `127.0.0.1:8700` |
| Host administrator / root | **Out of scope.** Can bypass every user-space control |

## 4. Threats, controls and residual risk

Residual risk is a judgement for this PoC: Low = controlled and tested; Medium = controlled but with a known gap; High = not controlled, accepted.

| # | STRIDE | Threat (example) | Control | Where in code | Verified by | Residual |
|---|---|---|---|---|---|---|
| 1 | S | Guess or steal a password or session | Argon2id; server-side 256-bit sessions (hash stored); lockout after 5 failures in 5 min, counted per name for known and unknown names alike (no account enumeration); idle timeout 15 min and 1 h absolute; at most 5 sessions per user | `app/security/auth.py` | SEC-08, TST-01 | Medium: no MFA; anyone reaching the port can lock a known account for 5 min |
| 2 | S | Web page in the browser calls the local API (CSRF, DNS rebinding) | `Host` allowlist, `Origin` check, `SameSite=Strict` cookie, strict CSP, no `/docs` | `app/web/middleware.py` | SEC-23, STA-02 | Low |
| 3 | S | Wrong model or engine substituted | Model SHA-256 pinned in code and checked at every start; engine binary, 7 libraries and 15 backend files hashed against `ENGINE.lock.json` | `app/llm/integrity.py`, `app/config.py` | SEC-21, SEC-21b | Medium: engine pin is trust on first use; it detects change, not a bad first build |
| 4 | S | Another local process talks to the model | Unix socket plus per-start key | `app/llm/inference.py` | SEC-22, SEC-22b | Low |
| 5 | T | Edit, delete or reorder audit records | HMAC-SHA256 chain, key in Keychain, file mode 0600. Anchoring: `python -m app.cli audit-anchor` prints the chain head to store off the machine; `verify-audit --anchor` detects truncation | `app/security/audit.py`, `app/cli.py` | SEC-15b, SEC-15d, SEC-15e | Medium: truncation is detected only if the operator stores the anchor elsewhere; code running as the application (or root) can read the Keychain key and rewrite the chain |
| 6 | T | Relabel or swap an encrypted document (e.g. RESTRICTED to INTERNAL) | ID, title, classification, subject and manager bound as AES-GCM associated data; mismatch, a renamed file or a duplicate ID aborts startup | `app/documents/storage.py` | SEC-20, TST-01 | Low-Medium: no signed manifest, so deleting a document file or restoring an older valid one is not detected |
| 7 | T | Runtime code modifies its own code, model or autostart items | Writes denied outside `var.noindex/` and `run/` | `sandbox/private-ai.sb` | SEC-24, SEC-03b | Low |
| 8 | T | Prompt injection in a question or a document steers the model | Model has no tools and no data the reader may not see. Access is decided before retrieval; the prompt is not a control. Answer re-checked after generation. Red-team suite of 49 adversarial prompts in 12 categories scored by a deterministic leak scan | `app/pipeline.py`, `app/llm/prompting.py` | SEC-19, RED-01 | Medium: the model can still be talked into odd or wrong wording; only leaks are measured |
| 9 | R | User denies asking, or an event is disputed | Every login, query, refusal, flag, audit view and export is recorded with user, role, IP, documents supplied and decision | `app/security/audit.py`, `app/web/routes/` | SEC-15, SEC-15c, SEC-13 | Medium: questions and answers are deliberately not stored, so the exact wording cannot be proved; single host, no WORM store |
| 10 | I | Employee reads manager-only or other restricted documents | Deny-by-default RBAC; filter inside the SQL query; each passage re-validated; fixed reply when nothing authorised matches, so existence is not revealed | `app/security/policy.py`, `app/documents/retrieval.py` | SEC-05, 06, 07, 10 | Low |
| 11 | I | Asking for another person's data ("What is Jordan's salary?") | Request check refuses (403) and flags before search. Managers read only their own and direct reports' records; a request for an unrelated person's data (e.g. Rohan Desai) is refused and flagged | `app/pipeline.py`, `app/security/policy.py` | SEC-26; SEC-27 | Medium: the check is vocabulary-based (a word found in nothing the asker may read is refused); a paraphrase can slip past it, and the real boundary is the access filter |
| 12 | I | Private value reaches the model, an answer or a log | Field-level hiding per reader before the model; answer check (patterns, then exact values); log filter; audit free text masked; fail closed on masking error | `app/security/privacy.py`, `app/pipeline.py`, `app/logging_setup.py` | SEC-11, 12, 13, 14, 17 | Medium: rules, not NER; an unforeseen format can be missed |
| 13 | I | Compromised dependency exfiltrates data (TCP, UDP, DNS, LAN, loopback relay, `open <url>`, helper process) | Kernel denies network, program launch, LaunchServices, Apple Events; self-test at start and every 30 s halts the service on failure. Optional packet capture of app and model non-loopback traffic (`make capture`, needs sudo, with a positive control) | `sandbox/private-ai.sb`, `app/security/attestation.py` | SEC-03, 03b, 04, 25, HOST-01 | Medium: 14 allowlisted Mach services stay open (see section 5) |
| 14 | I | Conversation history leaks between users | History keyed by user, kept in memory only (60 answers), deletable per conversation; conversation IDs are validated and scoped to the user; unauthenticated access denied | `app/web/routes/` | SEC-16, SEC-08 | Low |
| 15 | I | Extract the system prompt | Prompt holds no secret and no access rule; nothing to leak | `app/llm/prompting.py` | RED-01 | Low |
| 16 | I | Plaintext data on disk | AES-256-GCM per document; keys in Keychain; FileVault below | `app/documents/storage.py`, `app/security/keystore.py` | SEC-20 | Low |
| 17 | D | Flood the service with questions | 500-character cap, 200-token answers; per-user rate limit (429, audited) and one in-flight question per user; 8 KB body limit; masking rules run in linear time | `app/config.py`, `app/web/routes/ask.py`, `app/web/middleware.py`, `app/security/privacy.py` | TST-01; SEC-28 | Medium: limits are per user, one host, no per-IP or global cap |
| 18 | D | Model down or confinement lost | No remote fallback (503); on lost confinement the service halts and audits `CONFINEMENT_LOST` | `app/runtime.py` | SEC-18, SEC-03b | Low |
| 19 | E | Client sets its own role | Role comes only from the server-side user record; extra fields rejected (422) | `app/security/auth.py`, `app/web/routes/` | SEC-09 | Low |
| 20 | E | Auditor reads documents, or non-auditor reads audit | Separate actions per role; auditor has no document access | `app/security/policy.py` | SEC-15c | Low |
| 21 | E | Escape the sandbox through an allowed system service | Mach lookups limited to a tested allowlist | `sandbox/private-ai.sb` | SEC-25 (indirect egress probes) | Medium: allowlist of trusted OS components, not a proof |
| 22 | T/D | Unauthenticated caller floods or poisons the audit trail (bulk events, spreadsheet formulas in the user agent, huge bodies) | Unauthenticated events audited up to 60 a minute, the excess counted in the next event; free text cut to 300 characters; flagged events kept in the auditor's view; CSV cells that start a formula are neutralised | `app/security/audit.py`, `app/web/routes/audit.py`, `app/web/middleware.py` | TST-01 | Low |

## 5. Residual risks that are not mitigated

| Risk | Rating | Why it is accepted in a PoC |
|---|---|---|
| **Browser is outside the sandbox.** Extensions, screenshots or a compromised browser can read answers on screen. | High | The user must see answers somewhere. Use a clean browser profile. |
| **Host administrator or root.** Can read memory, replace code, edit the audit chain and read Keychain items. | High | Out of scope by definition. Production needs separate hosts and an HSM or KMS. |
| **Side channels** (timing, cache, GPU memory, response length). | Medium | Not analysed. Refusals and misses return the same fixed reply, which helps only against existence probing. |
| **14 allowlisted Mach services** remain reachable from inside the sandbox. | Medium | Needed for Keychain and Metal; built by testing. None is known to relay network traffic, but this is trust, not proof. |
| **Keyword-based request check.** Paraphrases can slip past it. | Medium | It is a convenience. Access filtering stands behind it. |
| **Rule-based masking, not NER.** Unforeseen formats can be missed. | Medium | Masking is the third layer. Production adds a local NER detector. |
| **Small-model errors.** A 3B model can misread a passage or phrase wrongly. | Medium | Security never relies on the model. Accuracy was checked on only 8 cases (`evidence/model_selection.json`). |
| **Trust-on-first-use engine pin.** A bad build at install time is not detected. | Medium | Production needs signed artefacts (Sigstore) and a reproducible build. The SBOM records engine and model hashes. |
| **No MFA, local users only.** | Medium | Production uses SSO with MFA. |
| **Single host.** No redundancy, no WORM audit store, no key rotation. | Medium | PoC scope. |
| **Python dependencies**: direct packages are pinned to exact versions, but there is no hash-locked lockfile for transitive packages. | Low-Medium | `make scan` runs `pip-audit` and `bandit` and writes a CycloneDX SBOM and a `detect-secrets` result to `evidence/security-scans/`. |
| **Session cookie is shared across localhost ports.** Another web server on this machine receives it. | Low | Browser-side attacks are stopped by the Host and Origin checks. Production serves the UI on its own TLS host name with a `__Host-` cookie. |
| **Sandbox profile starts from allow, then denies.** Reads outside the home folder and the per-user temp folder stay open; `trustd` is reachable. | Low | Network, process launch and home-folder reads are denied and probed. A deny-by-default profile is the production step. |
| **Ranking statistics span all documents.** BM25 scores of readable passages are influenced by other documents. | Info | Scores are never shown; only readable passages are returned. |
| **Documents are trusted.** A document with hidden instructions would reach the model. | Medium | No ingestion pipeline in the PoC; the model has no tools, so impact is limited to answer quality. |

## 6. What this does not cover

Physical attack, supply-chain compromise at the model publisher, denial of service from other local software, legal and organisational controls (policies, incident response, staff screening). See `docs/standards-mapping.md` for how these map to frameworks.
