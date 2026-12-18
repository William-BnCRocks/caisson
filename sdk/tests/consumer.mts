// Compile this file against the installed declarations, outside the source tree.
import { Caisson, type CallTool, type Report } from "@caisson/client";

export async function inspect(call: CallTool) {
  const client = new Caisson(call);
  const tools: string[] = (await client.listCapabilities()).operations;
  const project: string = (await client.projectStatus({ project: "kiwi" })).status;
  const { request } = await client.proposeEffect({ project: "kiwi", title: "Review", estimate_minutes: 30 });
  const state: Report = await client.getStatus({ request });
  const verified: false = state.verified;
  return { tools, project, verified, request };
}

export function invalid(client: Caisson) {
  // @ts-expect-error Requests stay strings on the wire.
  client.commitEffect({ request: 17 });
  // @ts-expect-error The tracker only accepts its closed set of project names.
  client.projectStatus({ project: "lime" });
  // @ts-expect-error An estimate is mandatory.
  client.proposeEffect({ project: "kiwi", title: "Review" });
}
