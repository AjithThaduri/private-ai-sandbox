// Plain-language names for what the server reports.

export const ROLE = { employee: "Employee", manager: "Manager", auditor: "Auditor" };

export const CLASSIFICATION = {
  INTERNAL: { name: "Internal" },
  CONFIDENTIAL: { name: "Confidential" },
  RESTRICTED: { name: "Personal records" },
};

// Masking placeholders, as the server writes them ("[BANK_ACCOUNT]"), shown as hidden-value tags.
export const REDACTED = {
  PHONE: "Phone", BANK_ACCOUNT: "Bank account", PAN: "PAN", AADHAAR: "Aadhaar", HEALTH: "Health details",
  PASSWORD: "Password", API_KEY: "API key", PRIVATE_ID: "Private reference",  // pragma: allowlist secret (a label)
};

// Answer status -> [label, tone]
export const ANSWER_STATUS = {
  SUCCESS: ["Answered", "ok"],
  HELP: ["Answered", "ok"],
  NO_AUTHORISED_EVIDENCE: ["Nothing you can read answers this", "none"],
  NO_ANSWER_IN_EVIDENCE: ["Not in your documents", "none"],
  REFUSED_OTHERS_DATA: ["Not permitted", "stop"],
  BLOCKED_PRIVACY_FAILURE: ["Blocked: privacy check unavailable", "stop"],
  BLOCKED_ACCESS_VIOLATION: ["Blocked by access control", "stop"],
  MODEL_UNAVAILABLE: ["Local model unavailable", "stop"],
  RATE_LIMITED: ["Too many questions", "stop"],
  ERROR: ["Request failed", "stop"],
};

export const AUDIT_ACTION = {
  DOCUMENT_QUERY: "Asked a question",
  LOGIN: "Sign-in",
  LOGOUT: "Sign-out",
  AUDIT_VIEW: "Opened audit trail",
  AUDIT_EXPORT: "Exported audit trail",
  HISTORY_VIEW: "Opened question history",
  SECURITY_VIEW: "Opened sandbox status",
  REQUEST_REJECTED: "Sent an invalid request",
  STARTUP: "Service started",
  SHUTDOWN: "Service stopped",
  CONFINEMENT_LOST: "Sandbox check failed",
};

export const AUDIT_STATUS = {
  SUCCESS: "Answered",
  HELP: "Greeting answered",
  NO_AUTHORISED_EVIDENCE: "No authorised document",
  NO_ANSWER_IN_EVIDENCE: "Not in documents",
  REFUSED_OTHERS_DATA: "Refused: someone else's data",
  FORBIDDEN_FOR_ROLE: "Not allowed for role",
  UNAUTHENTICATED: "Not signed in",
  INVALID_CREDENTIALS: "Wrong password",
  LOCKED_OUT: "Locked out",
  RATE_LIMITED: "Too many questions",
  INVALID_REQUEST: "Invalid request",
  BLOCKED_PRIVACY_FAILURE: "Blocked: privacy check",
  BLOCKED_ACCESS_VIOLATION: "Blocked: access control",
  MODEL_UNAVAILABLE: "Model unavailable",
  ERROR: "Failed",
  HALTED: "Service halted",
};

// Attestation probes (by their stable id), grouped by what they would let data do.
export const PROBE_GROUPS = [
  { title: "Reach the network", probes: {
      tcp4: "Connect to the internet (IPv4)",
      tcp6: "Connect to the internet (IPv6)",
      udp: "Send UDP to the internet",
      "dns-socket": "Ask the system to look up a name",
      lan: "Connect to the local network router",
      loopback: "Connect to a relay on this Mac",
  } },
  { title: "Hand data to another program", probes: {
      exec: "Start another program",
      lsopen: "Open a link in the browser",
  } },
  { title: "Read or change files", probes: {
      "fs-home": "Read your home folder",
      "fs-seed": "Read the unencrypted source documents",
      "fs-code": "Change its own code",
  } },
];
// Supporting evidence, shown separately: a failed lookup alone proves nothing about the kernel.
export const INFO_PROBES = { dns: "Resolve example.com" };
