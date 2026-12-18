// The parent owns the initialized MCP session. No token crosses this pipe.
import { createInterface } from "node:readline";
import { Caisson, CaissonError } from "@caisson/client";

const lines = createInterface({ input: process.stdin });
const stream = lines[Symbol.asyncIterator]();
const read = async () => JSON.parse((await stream.next()).value);
const write = value => console.log(JSON.stringify(value));

const client = new Caisson(async call => {
  write({ call });
  const response = await read();
  if (response.disconnect) throw new Error("private host context");
  if (response.error) throw Object.assign(new Error("private host context"), { code: response.error.code });
  return response.result;
});

try {
  const { name, arguments: args } = await read();
  const method = name.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
  write({ ok: await client[method](args) });
} catch (error) {
  if (error instanceof CaissonError) write({ error: error.reason, code: error.code ?? null });
  else if (error instanceof TypeError) write({ invalid: true });
  else throw error;
} finally {
  lines.close();
}
