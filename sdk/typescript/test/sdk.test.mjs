import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { authorize } from "../src/authorize.js";
import { makeId, parseId } from "../src/ids.js";
import { parseTaskContract, verifyTask } from "../src/contracts.js";
import { interceptRemote } from "../src/intercept.js";
import { scopeSetMatches } from "../src/scope.js";

const snapshotPath = process.env.SDK_SNAPSHOT;
const snapshot = snapshotPath
  ? JSON.parse(readFileSync(snapshotPath, "utf8"))
  : { entities: {}, edges: [] };

test("makeId is stable and prefixed", () => {
  assert.equal(makeId("agent", "Coder"), "agent:coder");
  assert.deepEqual(parseId("agent:coder"), { kind: "agent", slug: "coder" });
});

test("empty snapshot denies", () => {
  const decision = authorize(
    { entities: {}, edges: [] },
    { actor: "agent:coder", tool: "read_file", occurrence: "session:x" },
  );
  assert.equal(decision.outcome, "deny");
  assert.equal(decision.allowed, false);
});

test("compiled snapshot allows exact tool when provided", () => {
  if (!snapshotPath) return;
  const decision = authorize(snapshot, {
    actor: "agent:coder",
    tool: "read_file",
    occurrence: "session:occ-1",
  });
  assert.equal(decision.outcome, "allow");
  assert.equal(decision.allowed, true);
  assert.ok(decision.why);
  assert.equal(decision.why.grantor.startsWith("user:"), true);
});

test("substring tool is denied", () => {
  if (!snapshotPath) return;
  const decision = authorize(snapshot, {
    actor: "agent:coder",
    tool: "read_file_extra",
    occurrence: "session:occ-1",
  });
  assert.equal(decision.outcome, "deny");
});

test("unreachable sidecar fails closed", async () => {
  const result = await interceptRemote("http://127.0.0.1:1", {
    adapter: "mcp",
    actor: "agent:coder",
    tool: "read_file",
  }, 200);
  assert.equal(result.allowed, false);
  assert.equal(result.permissionDecision, "deny");
});

test("glob scopes match like the Python kernel", () => {
  assert.equal(scopeSetMatches([], null), true);
  assert.equal(scopeSetMatches(["src/**"], "src/a/b.py"), true);
  assert.equal(scopeSetMatches(["src/**"], "tests/a.py"), false);
  assert.equal(scopeSetMatches(["src/"], "src/a.py"), true);
  assert.equal(scopeSetMatches(["*.py"], "src/a.py"), false);
  assert.equal(scopeSetMatches(["**/*.py"], "src/a.py"), true);
  assert.equal(scopeSetMatches(["src/**", "!**/.env*"], "src/.env.local"), false);
  assert.equal(scopeSetMatches(["!.env*"], null), true);
  assert.equal(scopeSetMatches(["src/**"], null), false);
  assert.equal(scopeSetMatches(["artifact:repo-a"], "artifact:repo-a"), true);
});

test("snapshot glob scope allows nested file and rejects negation", () => {
  const snap = {
    entities: {
      "capability:write": { id: "capability:write", kind: "capability", properties: { tools: '["write_file"]' } },
      "authorization:a1": {
        id: "authorization:a1",
        kind: "authorization",
        properties: { principal: "agent:coder", valid_from: "2020-01-01T00:00:00+00:00" },
      },
    },
    edges: [
      { source: "authorization:a1", predicate: "grants", target: "capability:write" },
      { source: "authorization:a1", predicate: "granted_by", target: "user:owner" },
      { source: "authorization:a1", predicate: "scoped_to", target: "src/**" },
      { source: "authorization:a1", predicate: "scoped_to", target: "!**/.env*" },
    ],
  };
  const ok = authorize(snap, { actor: "agent:coder", tool: "write_file", target: "src/x/y.py" });
  assert.equal(ok.outcome, "allow");
  const env = authorize(snap, { actor: "agent:coder", tool: "write_file", target: "src/.env" });
  assert.equal(env.outcome, "deny");
  const outside = authorize(snap, { actor: "agent:coder", tool: "write_file", target: "tests/x.py" });
  assert.equal(outside.outcome, "deny");
});

test("session grants expire with the chat and project policy outranks them", () => {
  const snap = {
    entities: {
      "capability:files": {
        id: "capability:files",
        kind: "capability",
        properties: { tools: '["write_file"]' },
      },
      "capability:shell": {
        id: "capability:shell",
        kind: "capability",
        properties: { tools: '["bash"]' },
      },
      "authorization:durable": {
        id: "authorization:durable",
        kind: "authorization",
        properties: {
          principal: "agent:coder",
          status: "active",
          lifetime: "durable",
          valid_from: "2020-01-01T00:00:00+00:00",
        },
      },
      "authorization:session": {
        id: "authorization:session",
        kind: "authorization",
        properties: {
          principal: "agent:coder",
          status: "active",
          lifetime: "session",
          occurrence: "session:chat-1",
          valid_from: "2020-01-01T00:00:00+00:00",
        },
      },
    },
    edges: [
      { source: "authorization:durable", predicate: "grants", target: "capability:files" },
      { source: "authorization:durable", predicate: "granted_by", target: "user:owner" },
      { source: "authorization:durable", predicate: "scoped_to", target: "src/**" },
      { source: "authorization:session", predicate: "grants", target: "capability:files" },
      { source: "authorization:session", predicate: "grants", target: "capability:shell" },
      { source: "authorization:session", predicate: "granted_by", target: "user:owner" },
    ],
  };
  const inside = authorize(snap, {
    actor: "agent:coder",
    tool: "write_file",
    target: "src/app.py",
    occurrence: "session:chat-1",
  });
  assert.equal(inside.outcome, "allow");
  assert.equal(inside.why.lifetime, "durable");
  const widened = authorize(snap, {
    actor: "agent:coder",
    tool: "write_file",
    target: "tests/app.py",
    occurrence: "session:chat-1",
  });
  assert.equal(widened.outcome, "deny");
  const shellHere = authorize(snap, {
    actor: "agent:coder",
    tool: "bash",
    occurrence: "session:chat-1",
  });
  assert.equal(shellHere.outcome, "allow");
  assert.equal(shellHere.why.lifetime, "session");
  const shellOther = authorize(snap, {
    actor: "agent:coder",
    tool: "bash",
    occurrence: "session:other",
  });
  assert.equal(shellOther.outcome, "deny");
});

test("argument constraints match the Python kernel", () => {
  const snap = {
    entities: {
      "capability:payments": {
        id: "capability:payments",
        kind: "capability",
        properties: { tools: '["transfer_funds"]' },
      },
      "authorization:pay": {
        id: "authorization:pay",
        kind: "authorization",
        properties: {
          principal: "agent:coder",
          status: "active",
          valid_from: "2020-01-01T00:00:00+00:00",
          constraints: '{"amount":{"maximum":1000},"to":{"const":"acc_456"}}',
        },
      },
    },
    edges: [
      { source: "authorization:pay", predicate: "grants", target: "capability:payments" },
      { source: "authorization:pay", predicate: "granted_by", target: "user:owner" },
    ],
  };
  const ok = authorize(snap, {
    actor: "agent:coder",
    tool: "transfer_funds",
    arguments: { amount: 250, to: "acc_456" },
  });
  assert.equal(ok.outcome, "allow");
  assert.equal(ok.why.constraints.amount.maximum, 1000);
  const over = authorize(snap, {
    actor: "agent:coder",
    tool: "transfer_funds",
    arguments: { amount: 1001, to: "acc_456" },
  });
  assert.equal(over.outcome, "deny");
  assert.equal(over.denied_reason, "constraint_violation");
  const missing = authorize(snap, { actor: "agent:coder", tool: "transfer_funds" });
  assert.equal(missing.denied_reason, "missing_arguments");
  const pending = {
    ...snap,
    entities: {
      ...snap.entities,
      "authorization:pay": {
        ...snap.entities["authorization:pay"],
        properties: {
          ...snap.entities["authorization:pay"].properties,
          status: "pending",
          constraints: "",
        },
      },
    },
  };
  const notLive = authorize(pending, {
    actor: "agent:coder",
    tool: "transfer_funds",
    arguments: { amount: 1, to: "acc_456" },
  });
  assert.equal(notLive.outcome, "deny");
});

test("task contract verify does not average critical fails", () => {
  const contract = parseTaskContract({
    spec: {
      required: ["password can change", "existing sessions revoked"],
    },
  });
  const outcome = verifyTask(contract.required, {
    "password can change": true,
    "existing sessions revoked": false,
  });
  assert.equal(outcome.result, "FAIL");
});
