// server.json is what the MCP registry lists: its versions must match the package being published.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";

const read = (f) => JSON.parse(fs.readFileSync(new URL(`../${f}`, import.meta.url), "utf8"));

test("server.json versions equal package.json", () => {
  const { version } = read("package.json");
  const server = read("server.json");
  assert.equal(server.version, version, "server.json version");
  for (const p of server.packages) assert.equal(p.version, version, `server.json packages[${p.identifier}] version`);
});

test(".claude-plugin/plugin.json version equals package.json", () => {
  assert.equal(read(".claude-plugin/plugin.json").version, read("package.json").version);
});

test(".mcp.json runs the exact released version, never an unpinned npx", () => {
  const { version } = read("package.json");
  const args = read(".mcp.json").mcpServers.greenlit.args;
  assert.ok(args.includes(`greenlitlab@${version}`), `.mcp.json args ${JSON.stringify(args)}`);
});
