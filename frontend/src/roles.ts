// Canonical agent roles — the organizing principle of the pipeline (across all modes).
// Capability comes from the model picked per agent; "tier" is only a symbolic hint.
export const AGENT_ROLES = [
  "device-overview",
  "code-analysis",
  "recon-explorer", // bug-bounty: live black-box recon
  "attack-surface-planner",
  "vulnerability-researcher",
  "validator",
  "reporter",
  "ctf-coordinator", // CTF: drives the solver swarm
  "solver", // CTF: a swarm worker that captures the flag
];
