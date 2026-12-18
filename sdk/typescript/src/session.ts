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
    if (typeof status === "string" && refusals.includes(status)) throw new CaissonError(status);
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
      const bundle = data.receipts;
      if (!record(bundle) || !record(bundle.commitment)) throw invalid();
      if (status === "confirmed" ? !record(bundle.outcome) : bundle.outcome !== null) throw invalid();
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
