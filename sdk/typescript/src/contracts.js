export function parseAgentContract(doc) {
  const caps = doc.capabilities || [];
  const ids = caps.map((cap) =>
    typeof cap === "string" ? cap : String(cap.id || cap.name || ""),
  );
  return {
    kind: "AgentContract",
    id: doc.id || "",
    capabilities: ids.filter(Boolean),
    capability_policy: doc.capability_policy || "closed",
  };
}

export function parseTaskContract(doc) {
  const spec = doc.spec || doc;
  const metadata = doc.metadata || {};
  return {
    kind: "TaskContract",
    id: metadata.id || doc.id || "",
    required: spec.required || [],
    optional: spec.optional || [],
    forbidden: spec.forbidden || [],
  };
}

export function verifyTask(required, evidence, forbidden = []) {
  const failed = [];
  const unknown = [];
  let verified = 0;
  for (const item of required) {
    const value = evidence[item];
    if (value === true) verified += 1;
    else if (value === false) failed.push(item);
    else unknown.push(item);
  }
  for (const item of forbidden) {
    if (evidence[item] === true) failed.push(`forbidden:${item}`);
  }
  let result = "PASS";
  if (!required.length && !failed.length) result = "UNKNOWN";
  else if (failed.some((item) => String(item).startsWith("forbidden:"))) result = "FAIL";
  else if (failed.length) {
    const critical = failed.some((item) =>
      /session|single-use|tenant/i.test(String(item)),
    );
    result = critical || verified === 0 ? "FAIL" : "PARTIAL";
  } else if (unknown.length) result = verified ? "PARTIAL" : "UNKNOWN";
  return { result, verified, required: required.length, failed, unknown };
}
