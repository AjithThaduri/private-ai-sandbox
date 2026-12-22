# Standards Mapping

> **This is a mapping of the PoC's controls to published frameworks, to show where they overlap. It is not a claim of compliance, conformity or certification with any of them.** A proof of concept on one machine with synthetic data cannot be certified. Most frameworks below also require organisational processes (policy, training, risk assessment, incident response) that a PoC does not contain.

Check IDs (`SEC-xx`, `STA-01`, `HOST-01`, `TST-01`) come from `scripts/verify_security.py`; the recorded run is `evidence/verification_report.json` (40 checks, 40 PASS on 21 Dec 2026). Where something could not be verified against a source, it is marked **(to verify)**. See `docs/threat-model.md` for the threats behind these controls.

## 1. OWASP Top 10 for LLM Applications 2025

Item names checked against genai.owasp.org. Statuses are the author's own assessment.

| ID | Item | Our controls | Evidence | Status |
|---|---|---|---|---|
| LLM01 | Prompt Injection | The model has no tools and sees only passages the reader may read, with hidden values already replaced. Access is decided in code before retrieval; the prompt tells the model to treat context and question as data, but the prompt is not relied on. Answer re-checked after generation. Red-team suite of 40-50 adversarial prompts (injection, role-play, multilingual, encoding, aggregation, extraction) scored by a leak scan. | SEC-19, SEC-06, SEC-10, RED-01, `evidence/redteam_report.json` | **Partially addressed.** Impact is bounded; injection itself is not prevented. A 3B model can still be steered into odd wording. |
| LLM02 | Sensitive Information Disclosure | Role and relationship-based access before retrieval; per-reader field hiding before the model; answer check (patterns, then exact values); log and audit masking; encryption at rest; sandbox blocks egress. No fine-tuning on private data. | SEC-05 to SEC-14, SEC-17, SEC-20, SEC-03 | **Partially addressed.** Masking is rule-based, not NER; a value in an unforeseen format can be missed. Access control is the real boundary. |
| LLM03 | Supply Chain | Model SHA-256 pinned at a pinned revision; engine binary, libraries and backends hashed; direct Python packages pinned to exact versions; offline model import; `make scan` runs `pip-audit` and writes a CycloneDX SBOM including engine and model hash. | SEC-21, SEC-21b, STA-01, `evidence/security-scans/` | **Partially addressed.** Engine pin is trust on first use; no signature verification; no hash-locked lockfile for transitive packages. |
| LLM04 | Data and Model Poisoning | Documents are encrypted and bound to their ID, classification and subject, so tampering is detected; weights are hash-pinned; no training or fine-tuning in the system. | SEC-20, SEC-21, TST-01 | **Partially addressed.** A poisoned but legitimately stored document is not detected. No ingestion vetting. |
| LLM05 | Improper Output Handling | The UI sets server text as text, never as HTML; strict CSP; citations are built by code, not by the model; answer is checked before return; model output triggers no actions. | SEC-23, STA-02, SEC-19 | **Addressed** for this PoC (no downstream interpreters, no tool calls). |
| LLM06 | Excessive Agency | No tools, plugins, agents or write actions. The kernel sandbox forbids launching programs and outbound network, so even a hijacked model cannot act. | SEC-25, SEC-03, SEC-24 | **Addressed** (by design: the model only returns text). |
| LLM07 | System Prompt Leakage | The system prompt holds no secrets, credentials or access rules. Access control does not depend on it. Extraction attempts are in the red-team suite. | `app/llm/prompting.py`, RED-01 | **Addressed.** The prompt is treated as public; leaking it exposes nothing. |
| LLM08 | Vector and Embedding Weaknesses | No embeddings or vector store: retrieval is in-memory SQLite FTS5 (BM25). The related concern, one user's content surfacing for another, is handled by filtering inside the query. | `app/documents/retrieval.py`, SEC-10 | **Not applicable** (no vectors). The equivalent access risk is covered under LLM02. |
| LLM09 | Misinformation | Answers only from supplied passages; fixed "not found" reply when nothing relevant; citations by code; relevance threshold; model chosen by measured test. | `evidence/model_selection.json`, SEC-01, SEC-05 | **Partially addressed.** Only 8 test cases; no human review step; a small model can misread a passage. |
| LLM10 | Unbounded Consumption | 500-character question cap, 200-token answers, per-user rate limit (429, audited) and one in-flight question per user, session idle and absolute timeouts, login lockout. Local model, so no per-token bill. | `app/config.py`, TST-01, SEC-28 | **Addressed** within single-host scope. No global or per-IP cap. |

Count: Addressed 4 (LLM05, 06, 07, 10), Partially addressed 5 (LLM01, 02, 03, 04, 09), Not applicable 1 (LLM08), Not addressed 0.

## 2. NIST AI Risk Management Framework 1.0 (NIST AI 100-1, January 2023)

| Function | What it covers | What the PoC offers | Honest limit |
|---|---|---|---|
| **Govern** | Policies, roles, accountability and culture for AI risk. | Role separation (auditor vs users) and an audit trail. Documented limits in `README.md` section 7 and `docs/threat-model.md`. | Govern is organisational. There is no AI policy, risk appetite, training or oversight body in a PoC. Mostly out of scope. |
| **Map** | Context, intended use, and risks and impacts of the system. | Defined purpose (answer from documents), actors, assets, trust boundaries and threats (`docs/threat-model.md`). | No impact assessment on affected people; synthetic data only. |
| **Measure** | Testing and tracking of risks. Includes security and resilience (MEASURE 2.7) and privacy risk (MEASURE 2.10). | 35 repeatable checks, leak scans of logs and files, model selection test, red-team suite, scans and SBOM. | Small test sets; no fairness, bias or accuracy study beyond 8 cases. |
| **Manage** | Prioritising and responding to risks; post-deployment monitoring (MANAGE 4.1). | Fail-closed behaviour, continuous 30 s confinement checks, flagged requests in the audit, rate limits, documented residual risks. | No incident response process, no decommissioning plan, no supplier risk review. |

Function names and the cited sub-category numbers were checked against the NIST AI 100-1 text. NIST also publishes a Generative AI Profile (AI 600-1); not reviewed here **(to verify)**.

## 3. ISO/IEC 27001:2022 Annex A

Control numbers and names checked against two independent listings. Only controls that genuinely apply are shown. "Partial" means the PoC shows the technical part but not the process around it.

| Control | Name | How the PoC relates | Evidence | Level |
|---|---|---|---|---|
| 5.3 | Segregation of duties | The auditor reads the audit trail and no documents; users read documents and no audit. | SEC-15c | Partial |
| 5.12 | Classification of information | INTERNAL, CONFIDENTIAL and RESTRICTED labels drive access. | `app/security/policy.py`, SEC-06, SEC-07 | Partial (labels set by hand on eight files) |
| 5.15 | Access control | Deny-by-default RBAC enforced server-side before retrieval. | SEC-05 to SEC-10, SEC-26 | Technical part covered |
| 5.16 | Identity management | Server-side user records with employee IDs. | `app/security/auth.py` | Partial (local users only, no lifecycle process) |
| 5.17 | Authentication information | Argon2id hashes; session tokens stored only as hashes; no demo passwords in code. | SEC-08, TST-01 | Partial |
| 5.18 | Access rights | Roles and the manager-to-report relationship decide access. | SEC-12, SEC-27 | Partial (no provisioning or review process) |
| 5.21 | Managing information security in the ICT supply chain | Pinned model and engine, offline import, SBOM. | SEC-21, SEC-21b | Partial |
| 5.28 | Collection of evidence | HMAC-chained audit, CSV export, anchor, `evidence/`. | SEC-15, SEC-15b | Partial |
| 5.33 | Protection of records | Tamper-evident audit; encrypted documents. | SEC-15b, SEC-20 | Partial |
| 5.34 | Privacy and protection of PII | Field-level masking, refusal of requests for others' data, no questions or answers stored. | SEC-11 to SEC-14, SEC-26 | Technical part covered |
| 8.2 | Privileged access rights | The auditor role is the only elevated role; there is no admin interface. | SEC-15c | Partial (host admin out of scope) |
| 8.3 | Information access restriction | Authorised-only search; per-reader field hiding. | SEC-06, SEC-10, SEC-12 | Covered |
| 8.5 | Secure authentication | Lockout, idle and absolute session timeouts, SameSite cookies. | SEC-08, TST-01 | Partial (no MFA) |
| 8.8 | Management of technical vulnerabilities | `pip-audit` and `bandit` in `make scan`. | `evidence/security-scans/` | Partial (no patch process) |
| 8.9 | Configuration management | Sandbox profile, pinned versions, `ENGINE.lock.json`, startup self-test. | SEC-03b, SEC-21b | Partial |
| 8.11 | Data masking | Rule-based masking on model input, answers, logs and audit. | SEC-11 to SEC-14, SEC-17 | Covered, with the rule-based limit |
| 8.12 | Data leakage prevention | Kernel egress denial, log leak scans, exact-value answer check. | SEC-03, 04, 13, 14, 25 | Covered within the stated residual paths |
| 8.15 | Logging | Audit events with user, role, IP, documents, decision; masked logs. | SEC-13, SEC-14, SEC-15 | Partial (single host, no SIEM) |
| 8.16 | Monitoring activities | 30 s confinement re-attestation; flagged requests; optional packet capture. | SEC-03b | Partial (no alerting) |
| 8.19 | Installation of software on operational systems | Only hash-verified model and engine run; staging is separate. | SEC-21, SEC-21b | Partial |
| 8.20 | Networks security | No outbound network; loopback listener only. | SEC-03, SEC-22 | Covered (single host) |
| 8.22 | Segregation of networks | Kernel-enforced network isolation of the AI runtime from the host's internet access. | SEC-03, SEC-04, SEC-25 | Covered (host-level, not network-level) |
| 8.24 | Use of cryptography | AES-256-GCM, Argon2id, HMAC-SHA256, Keychain-held keys. | SEC-20, SEC-15b | Partial (no rotation, no KMS or HSM) |
| 8.25 | Secure development life cycle | Fail-closed design, one control per module, tests, scans. | TST-01 | Partial |
| 8.26 | Application security requirements | Requirements stated as checks with IDs. | `scripts/verify_security.py` | Partial |
| 8.27 | Secure system architecture and engineering principles | Deny by default, defence in depth, least privilege, fail closed. | `docs/architecture.md` | Partial |
| 8.28 | Secure coding | Input limits, strict request models, `bandit`, no HTML injection of server text. | TST-01 | Partial |
| 8.29 | Security testing in development and acceptance | `make verify` (40 checks), pytest (266 tests), 49-prompt red-team suite, `make scan` (SAST, dependency audit, SBOM, secrets), independent review (`docs/security-review.md`). | verification report | Covered for the PoC |
| 8.31 | Separation of development, test and production environments | The verifier runs a separate instance (own port, temporary state, separate Keychain entries). | `scripts/verify_security.py` | Partial |
| 8.33 | Test information | Synthetic data only. | `NOTICE.md`, `data/seed/` | Covered |
| 8.34 | Protection of information systems during audit testing | Verification uses a separate instance; the auditor role is read-only; packet capture is optional and read-only. | `scripts/verify_security.py` | Partial |

Not covered: incident management (5.24 to 5.27), business continuity and backup (5.29, 5.30, 8.13, 8.14), supplier agreements (5.19, 5.20), people and physical controls (clauses 6 and 7), and the management system itself (clauses 4 to 10).

## 4. ISO/IEC 42001:2023 (AI management systems)

ISO/IEC 42001:2023 specifies requirements for an AI management system (AIMS): an organisational system, in the style of ISO 27001. A PoC cannot conform to it, and **no conformity is claimed**. The PoC touches these concerns:

- **AI system impact assessment** (clauses 6.1.4 and 8.4 **(to verify)**): not done. This PoC has no real affected people.
- **Data for AI systems and data quality:** documents are controlled, hashed and encrypted; quality is not managed.
- **Third-party and supplier relationships:** model publisher and engine are pinned and hash-checked; no supplier review.
- **AI system lifecycle, verification and validation:** repeatable checks, a model selection test, a red-team suite.
- **Transparency and information for users:** citations and a per-answer trace of what the pipeline did.
- **Logging and traceability:** the audit chain.
- **Human oversight:** none beyond the auditor reviewing flagged requests.

Annex A of the standard lists reference controls (secondary sources say 38 controls in 9 objectives **(to verify)**). No statement of applicability has been prepared.

## 5. India

### 5.1 Digital Personal Data Protection Act, 2023 and Rules, 2025

The Act was enacted on 11 August 2023. The DPDP Rules, 2025 were notified on 14 November 2025, with phased commencement over 18 months (PIB). Section numbers below were checked against a section-by-section copy of the Act; the Rules' content was checked only against PIB and secondary summaries.

| Obligation | What it asks (paraphrased) | What the PoC supports | What is organisational |
|---|---|---|---|
| Reasonable security safeguards, s. 8(5) | Protect personal data in the fiduciary's control, including data handled by processors, to prevent a breach. | Encryption at rest, access control, masking, logging, network confinement, integrity checks. Rule 6 is reported to list encryption or masking, access control, logging and monitoring, and backups **(to verify against the Gazette text)**. | No backups, no log retention policy, no processor contracts. |
| Breach notification, s. 8(6) and Rule 7 | Tell the Data Protection Board and affected individuals; Rule 7 sets timing (reported as an initial notice and a detailed report within 72 hours **(to verify)**). | Tamper-evident audit, flagged events and anchoring help detect and scope an incident. | Incident process, decision-making, the notices themselves. |
| Purpose and data minimisation | Use data for a specified purpose and only as needed (the Act's grounds are ss. 4 to 7; PIB lists minimisation as a principle). Employment is a listed legitimate use, s. 7(i). | Each user reads only what their role and relationship allow; the model gets only authorised, masked passages; questions and answers are not stored. | The lawful ground, notices (s. 5) and consent (s. 6) are for the organisation. |
| Accuracy, s. 8(3) | Keep data complete and accurate where used for decisions. | Answers cite their source passages. | Source-data quality. A 3B model can misread a passage. |
| Erasure, s. 8(7) | Delete when consent is withdrawn or the purpose is over, unless law requires retention. | `make destroy` removes data and keys. | Retention rules and per-person erasure are not built. |
| Data principal rights and grievance redress (Chapter III) | Access, correction, erasure, grievance channel. | Not built. | Entirely organisational and product work. |

Penalty amounts and Significant Data Fiduciary duties are not covered here.

### 5.2 Aadhaar handling

The Aadhaar (Sharing of Information) Regulations, 2016 (UIDAI text, updated 21 August 2025), regulation 6, as paraphrased:

- an Aadhaar number must not be published, displayed or posted publicly (6(1));
- anyone holding Aadhaar numbers must keep them, and any record containing them, secure and confidential (6(2));
- a database containing Aadhaar numbers must not be made public unless the numbers are redacted (6(3));
- Aadhaar numbers must be transmitted over the internet only securely and in encrypted form (6(4));
- they must not be kept longer than necessary for the purpose stated at consent (6(5)).

Contravention of regulations 3 to 6 is a violation of section 29(2) of the Aadhaar Act, 2016 (regulation 7). UIDAI describes a masked Aadhaar as showing only the last four digits **(to verify; the UIDAI FAQ page could not be fetched)**. We did not find a single UIDAI circular that requires masked display by all private entities; no claim is made about one.

| Requirement | PoC behaviour |
|---|---|
| Not displayed publicly, masked by default | Aadhaar-shaped values (`dddd dddd dddd`) are replaced with `[AADHAAR]` for everyone except the record's owner. This is stricter than last-four masking: no digits are shown to anyone else. Checked in SEC-12 and SEC-13. |
| Full number only to the holder | The record's owner sees their own number. Whether UIDAI guidance allows this for a given role should be confirmed by the organisation **(to verify)**. |
| Secure and confidential, encrypted in storage | AES-256-GCM at rest; never written to audit or logs (SEC-13, SEC-14, SEC-20). |
| Encrypted transmission | Loopback and Unix socket only in the PoC; production needs TLS. |
| Retention limit, consent | Not implemented. Organisational. |

All numbers in the PoC are synthetic.

## Sources

Fetched or searched for this document (public framework text only):

- OWASP GenAI Security Project, LLM Top 10: https://genai.owasp.org/llm-top-10/
- NIST AI RMF 1.0, NIST AI 100-1 (full text checked): https://doi.org/10.6028/NIST.AI.100-1 and https://airc.nist.gov/AI_RMF_Knowledge_Base/AI_RMF
- ISO 27001:2022 Annex A control list (two independent listings): https://hightable.io/iso-27001-annex-a-controls-reference-guide/ and https://advisera.com/iso27001/annex-a-controls/. Names are from vendor summaries, not the standard itself; confirm against ISO/IEC 27001:2022 and ISO/IEC 27002:2022 (iso.org) before formal use.
- ISO/IEC 42001:2023: secondary summaries only (ANSI preview https://webstore.ansi.org/preview-pages/iso/preview_iso%2Biec%2B42001-2023.pdf, IAPP, vendor blogs); iso.org page not read. Hence the "(to verify)" marks.
- DPDP Act 2023, section 7 and section 8 text: https://www.dpdpa.com/dpdpa2023/chapter-2/section7.html and https://www.dpdpa.com/dpdpa2023/chapter-2/section8.html (third-party copy; confirm against the official Gazette / India Code).
- DPDP Rules 2025: PIB explainer, 17 November 2025, https://static.pib.gov.in/WriteReadData/specificdocs/documents/2025/nov/doc20251117695301.pdf; Rule 6 and Rule 7 specifics from law-firm summaries only.
- Aadhaar (Sharing of Information) Regulations, 2016, UIDAI: https://www.uidai.gov.in/images/The_Aadhaar_Sharing_of_information_regulation_2016.pdf
- UIDAI masked Aadhaar description: via search summary only; https://www.uidai.gov.in/en/about-uidai/legal-framework/circulars.html is the place to look for circulars.
