# Security review: findings and status

**Reviewed:** 21 December 2026, on the code in this folder.

**Reviewer:** a separate AI reviewer, working apart from the author. It was given the code and none of the author's conclusions. This is not a human penetration test.

**Method:** a white-box review of every source file, plus 27 throwaway probes run in process against the real application code. The probes used a stand-in model that echoes its whole context, the worst case for leaks, and temporary state. The live sandbox, the Keychain and the network were not touched.

**Result:** no Critical or High finding. Across 224 adversarial prompts, no hidden field and no out-of-scope record reached the model prompt or an answer, for either the employee or the manager role. The findings concern the edges of the system: availability, the audit trail and information about who exists.

| Severity | Found | Fixed | Partly fixed | Stated as a limit |
|---|---|---|---|---|
| Medium | 4 | 4 | 0 | 0 |
| Low | 10 | 2 | 3 | 5 |
| Info | 5 | 3 | 0 | 2 |

After the fixes, each probe was re-run. Every fixed finding no longer reproduces. Each fix has a regression test in `tests/test_hardening.py`, which is part of `make test`.

## Findings

| ID | Severity | Finding | Status | What changed / why accepted |
|---|---|---|---|---|
| F-01 | Medium | Masking rules backtracked badly on long runs of spaces. A 3 KB request without a session stalled the service for seconds. | Fixed | Masking rules use atomic groups and run in linear time: 50,000 characters now take about 5 ms. Request bodies are limited to 8 KB. |
| F-02 | Medium | Refusals differed for real and invented names when the name was lower case or began the sentence, so a user could learn who works here. | Fixed | Any word that appears in nothing the user may read is refused, in any case or position. Real and invented names now get the same 403. |
| F-03 | Medium | A user agent starting with `=` reached the auditor's CSV export as a spreadsheet formula. | Fixed | Cells that start with `= + - @`, tab or carriage return are prefixed with `'`. |
| F-04 | Medium | Requests without a session could fill the audit trail and push flagged events out of the auditor's view. | Fixed | Requests without a session are audited up to 60 a minute, with the excess counted in the next event. Free text is cut to 300 characters. The view always includes up to 100 older flagged events. |
| F-05 | Low | Unknown names shared one lockout counter, so a locked unknown name and an unlocked real one could be told apart. | Fixed | Every name has its own counter, held as a keyed digest, in a bounded table. |
| F-06 | Low | Anyone who can reach the port can lock a known account for 5 minutes. | Stated as a limit | This is the cost of a hard lockout. Production uses SSO with MFA and per-client back-off. |
| F-07 | Low | Browsers scope cookies by host, not port, so another local web server would receive the session cookie. | Stated as a limit | The Host and Origin checks stop browser-side attacks. Production serves the UI on its own TLS host name with a `__Host-` cookie. |
| F-08 | Low | The application process can read its own Keychain keys, so code running as the application could re-sign a rewritten audit log. | Stated as a limit | Recorded in the threat model and architecture. Production writes the audit log from a separate service into a WORM store, with keys in an HSM or KMS. |
| F-09 | Low | Removing the newest audit records leaves a valid shorter chain. | Partly fixed | `audit-anchor` and `verify-audit --anchor` detect it when the operator stores the anchor elsewhere (verifier SEC-15e). The wording now says "except the newest". Automatic external anchoring is a production step. |
| F-10 | Low | An extra copy of an older document envelope was loaded as a second document. A deleted document went unnoticed. | Partly fixed | A duplicate ID, or a file name that does not match the document ID, now aborts startup. A signed manifest, which would detect deletion and rollback, is not built. |
| F-11 | Low | The sandbox profile starts from "allow" and denies network, process launch and home-folder reads. Some other channels stay open, including reads outside the home folder and the certificate service. | Stated as a limit | Recorded under sandbox residuals. Nothing gives code execution inside the runtime. Production uses a deny-by-default profile or a container. |
| F-12 | Low | Every role could re-run the sandbox probes as fast as it liked, and one failed check halts the service. | Partly fixed | An on-demand re-check runs at most once every 5 seconds. Halting on a failed check is deliberate (fail closed). |
| F-13 | Low | Python dependencies are pinned to versions, not hashes. | Stated as a limit | `make scan` audits them (0 known vulnerabilities) and writes an SBOM. Production installs with `--require-hashes`. |
| F-14 | Low | The model-server log grew without limit, and there was no limit on request size. | Fixed | Logs are capped at 5 MB and rotated. Bodies are capped at 8 KB (413), and a body without a declared length is refused (411). |
| F-15 | Info | Masking is rule-based and tied to the seed formats. | Stated as a limit | Masking is the last of three layers. The exact-value check on answers catches values in unforeseen formats if they are in the document set. |
| F-16 | Info | The retrieval description said unreadable passages are never scored, but BM25 statistics cover the whole index. | Fixed (wording) | The description is corrected. Scores are never shown, and only readable passages are returned. |
| F-17 | Info | There was no limit on sessions per user. | Fixed | At most 5 sessions per user. A sixth sign-in ends the oldest. |
| F-18 | Info | The Keychain backend could be changed by an environment variable. | Fixed | The macOS Keychain backend is set explicitly in code. |
| F-19 | Info | The headers could add Permissions-Policy and COEP. | Fixed | Both are added. |

## What the reviewer checked and found sound

- **Authentication:** Argon2id. Equal hashing work for unknown users (20.7 ms against 20.6 ms median). A new token at every sign-in. Server-side revocation and expiry.
- **Access control:** enforced inside the SQL query and again on every passage. The manager reaches only their own and direct reports' records. The auditor reads no documents.
- **Hidden fields:** with an echo-everything model, no bank, PAN, Aadhaar, phone, health or password value from a record the reader may not see appeared in any prompt or answer.
- **Request handling:** Host and Origin allow-lists. No `innerHTML` or inline script in the UI. Generic error bodies. Security headers on every response, refusals included.
- **Audit trail:** the HMAC chain detects in-place edits. Newlines in a user name cannot split records. Questions, answers and document text are never recorded.
- **Encryption:** AES-256-GCM from pyca/cryptography with a fresh 96-bit nonce each time. Metadata is bound as associated data.
