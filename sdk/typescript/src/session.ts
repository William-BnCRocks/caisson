/** The caller supplies an authenticated, initialized MCP session. */
export type CallTool = (input: { name: string; arguments: Record<string, unknown> }) => Promise<unknown>;
export type Capabilities = { connection: string; operations: string[] };
export type Project = { project: string; status: string };
export type Proposal = { request: string; status: "needs_approval" };
export type Effect = {
  request: string;
  status: "needs_approval" | "approved" | "denied" | "expired" | "revoked" | "confirmed" | "uncertain";
  receipts?: Record<string, unknown>;
};
export type Report = { reported: Effect; verified: false };

export class CaissonError extends Error {
  constructor(readonly reason: string, readonly code?: number) {
    super(reason);
    this.name = "CaissonError";
  }
}

export function validRequest(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,15}$/.test(value);
}

const refusals = ["needs_approval", "denied", "expired", "revoked", "consumed", "paused", "uncertain"];
const decisions = ["needs_approval", "approved", "denied", "expired", "revoked"];

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function fields(value: unknown, ...keys: string[]): value is Record<string, unknown> {
  return record(value) && Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k));
}

function octets(value: unknown, size: number): boolean {
  return Array.isArray(value) && value.length === size &&
    Array.from(value).every(n => Number.isInteger(n) && n >= 0 && n < 256);
}

function uint(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function payload(signed: unknown): unknown {
  return fields(signed, "payload", "signature") && octets(signed.signature, 64) ? signed.payload : undefined;
}

// Check the dev.8 wire structure and request identity. Authentication and
// comparison to the owner's preview belong to the independent verifier.
function receiptShape(data: Record<string, unknown>): boolean {
  const bundle = data.receipts;
  if (!fields(data, "request", "status", "receipts") || !fields(bundle, "commitment", "outcome")) return false;
  const commit = payload(bundle.commitment);
  if (!fields(commit, "intent", "approved_at", "committed_at") ||
      !uint(commit.approved_at) || !uint(commit.committed_at)) return false;
  const intent = commit.intent;
  if (!fields(intent, "owner", "caller", "connection", "grant", "request", "deadline", "call") ||
      typeof intent.owner !== "string" || typeof intent.caller !== "string" || typeof intent.connection !== "string" ||
      !octets(intent.grant, 16) || !uint(intent.deadline) ||
      !uint(intent.request) || String(intent.request) !== data.request) return false;
  const call = intent.call;
  if (!fields(call, "project", "action") || typeof call.project !== "string" ||
      !fields(call.action, "draft_issue")) return false;
  const draft = call.action.draft_issue;
  if (!fields(draft, "title", "minutes") || typeof draft.title !== "string" ||
      !uint(draft.minutes) || draft.minutes >= 2 ** 16) return false;
  if (data.status === "uncertain") return bundle.outcome === null;
  const outcome = payload(bundle.outcome);
  if (!fields(outcome, "commitment_signature", "observed_at", "evidence") ||
      !octets(outcome.commitment_signature, 64) || !uint(outcome.observed_at)) return false;
  const evidence = outcome.evidence;
  return fields(evidence, "request", "project", "title", "private", "estimate_seconds", "draft_id") &&
    evidence.request === intent.request && typeof evidence.project === "string" && typeof evidence.title === "string" &&
    typeof evidence.private === "boolean" && uint(evidence.draft_id) &&
    uint(evidence.estimate_seconds) && evidence.estimate_seconds < 2 ** 32;
}

function failure(tool: string, reason: string, value?: unknown): CaissonError {
  // Only invalid arguments or an unavailable tool reliably exclude execution.
  const code = typeof value === "number" && Number.isInteger(value) ? value : undefined;
  if (code === -32602) reason = "unavailable";
  else if (tool === "commit_effect") reason = "uncertain";
  else if (code !== undefined) reason = "rpc_error";
  return new CaissonError(reason, code);
}

function decode(tool: string, expected: unknown, result: unknown): unknown {
  const invalid = () => failure(tool, "invalid_response");
  if (!record(result)) throw invalid();
  if ("error" in result) {
    if (!record(result.error) || "structuredContent" in result || "result" in result) throw invalid();
    throw failure(tool, "invalid_response", result.error.code);
  }
  const data = result.structuredContent;
  if (!record(data) || typeof result.isError !== "boolean") throw invalid();
  const status = data.status;
  if (result.isError) {
    if (fields(data, "status") && typeof status === "string" && refusals.includes(status) &&
        !(tool === "commit_effect" && status === "paused")) throw new CaissonError(status);
    throw invalid();
  }
  if (tool === "list_capabilities") {
    const ops = data.operations;
    if (data.connection === "tracker" && Array.isArray(ops) && ops.every(s => typeof s === "string")) return data;
  } else if (tool === "project_status") {
    if (data.project === expected && status === "green") return data;
  } else if (tool === "propose_effect") {
    if (status === "needs_approval" && validRequest(data.request)) return data;
  } else if (data.request === expected && typeof status === "string") {
    if (status === "confirmed" || status === "uncertain") {
      if (!receiptShape(data)) throw invalid();
    } else if (tool !== "get_status" || !decisions.includes(status) || "receipts" in data) {
      throw invalid();
    }
    // The original structured result is input to a separate pinned-key verifier.
    return { reported: data, verified: false };
  }
  throw invalid();
}

export class Session {
  constructor(private readonly callTool: CallTool) {}

  protected async invoke(name: string, args: Record<string, unknown>): Promise<unknown> {
    const expected = args.request ?? args.project;
    let result: unknown;
    try {
      result = await this.callTool({ name, arguments: args });
    } catch (error) {
      throw failure(name, "transport", record(error) ? error.code : undefined);
    }
    return decode(name, expected, result);
  }
}
