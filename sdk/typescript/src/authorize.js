import { constraintsSatisfy, loadConstraintsForAuthorize } from "./constraints.js";
import { scopeSetMatches } from "./scope.js";

const WHY_REQUIRED = ["authorization", "grantor", "capability", "chain"];

export function normalizeTool(toolName) {
  let name = String(toolName || "").trim();
  if (name.toLowerCase().startsWith("hermes:")) {
    name = name.split(":").slice(1).join(":");
  }
  return name.toLowerCase();
}

export function finalizeDecision(decision) {
  const outcome = decision.outcome || (decision.allowed ? "allow" : "deny");
  if (outcome === "confirm") {
    if (incompleteWhy(decision.why)) {
      return deny(decision, "incomplete_why");
    }
    return { ...decision, allowed: false, outcome: "confirm" };
  }
  if (!decision.allowed) {
    return { ...decision, why: null, outcome: "deny" };
  }
  if (incompleteWhy(decision.why)) {
    return deny(decision, "incomplete_why");
  }
  return { ...decision, outcome: "allow" };
}

/**
 * Compiled-state authorizer. Same rules as Python control_kernel.authorize.
 * Does not load OWL, SHACL, or a network.
 */
export function authorize(snapshot, request, at) {
  const actor = request.actor;
  const tool = normalizeTool(request.tool);
  const target = request.target ?? null;
  const occurrence = request.occurrence ?? null;
  const arguments_ = request.arguments ?? null;
  const clock = at || request.at || new Date().toISOString();
  try {
    return finalizeDecision(
      authorizeInner(snapshot, actor, tool, target, occurrence, arguments_, clock),
    );
  } catch {
    return deny({ actor, tool, target, occurrence }, "authorize_exception");
  }
}

function authorizeInner(snapshot, actor, tool, target, occurrence, arguments_, at) {
  const entities = snapshot.entities || {};
  const edges = snapshot.edges || [];
  let mode = "direct";
  let chainActors = [actor];
  let { matches, constraintReason } = covering(
    entities,
    edges,
    actor,
    tool,
    target,
    occurrence,
    at,
    arguments_,
  );
  if (!matches.length) {
    const parent = liveDelegationParent(edges, actor, occurrence);
    if (parent) {
      ({ matches, constraintReason } = covering(
        entities,
        edges,
        parent,
        tool,
        target,
        occurrence,
        at,
        arguments_,
      ));
      mode = "delegated";
      chainActors = [actor, parent];
    }
  }
  const base = {
    allowed: false,
    actor,
    tool,
    target,
    occurrence,
    denied_reason: constraintReason || "no_authorization",
    why: null,
    outcome: "deny",
  };
  if (!matches.length) return base;
  const { auth, capId } = matches[0];
  const grantor = grantedBy(edges, auth.id);
  if (!String(grantor).startsWith("user:")) {
    return { ...base, denied_reason: "no_authorizer" };
  }
  const chain = [];
  for (const node of [...chainActors, grantor]) {
    if (!chain.includes(node)) chain.push(node);
  }
  const why = {
    authorization: auth.id,
    grantor,
    capability: capId,
    chain,
    mode,
    scope: scopesOf(edges, auth.id),
    constraints: (() => {
      const stored = loadConstraintsForAuthorize(props(auth).constraints || "");
      return stored && typeof stored === "object" ? stored : {};
    })(),
    lifetime: lifetimeOf(auth),
    session: sessionOf(auth) || null,
    valid_from: props(auth).valid_from || null,
    valid_until: props(auth).valid_until || null,
  };
  if (props(auth).must_confirm === "true") {
    return {
      allowed: false,
      actor,
      tool,
      target,
      occurrence,
      denied_reason: null,
      why,
      outcome: "confirm",
    };
  }
  return {
    allowed: true,
    actor,
    tool,
    target,
    occurrence,
    denied_reason: null,
    why,
    outcome: "allow",
  };
}

function covering(entities, edges, principal, tool, target, occurrence, at, arguments_) {
  const found = [];
  let constraintReason = null;
  const projectPolicy = durablePolicyForTool(entities, edges, principal, tool, at);
  for (const auth of liveAuthorizations(entities, principal, at)) {
    if (!sessionCovers(auth, occurrence)) continue;
    if (projectPolicy && lifetimeOf(auth) === "session") continue;
    if (!scopeMatches(edges, auth.id, target)) continue;
    const caps = grantedCapabilities(edges, auth.id).filter((capId) =>
      capabilityAllowsTool(entities, capId, tool),
    );
    if (!caps.length) continue;
    const reason = constraintsSatisfy(
      loadConstraintsForAuthorize(props(auth).constraints || ""),
      arguments_,
    );
    if (reason) {
      if (constraintReason !== "unknown_constraint_operator") {
        constraintReason = reason;
      }
      continue;
    }
    for (const capId of caps) found.push({ auth, capId });
  }
  found.sort((a, b) => (lifetimeOf(a.auth) === "durable" ? 0 : 1) - (lifetimeOf(b.auth) === "durable" ? 0 : 1));
  return { matches: found, constraintReason };
}

function lifetimeOf(auth) {
  return props(auth).lifetime === "session" ? "session" : "durable";
}

function sessionOf(auth) {
  return props(auth).occurrence || "";
}

function sessionCovers(auth, occurrence) {
  if (lifetimeOf(auth) !== "session") return true;
  const bound = sessionOf(auth);
  return Boolean(bound && occurrence && bound === occurrence);
}

function durablePolicyForTool(entities, edges, principal, tool, at) {
  for (const auth of liveAuthorizations(entities, principal, at)) {
    if (lifetimeOf(auth) === "session") continue;
    for (const capId of grantedCapabilities(edges, auth.id)) {
      if (capabilityAllowsTool(entities, capId, tool)) return true;
    }
  }
  return false;
}

function liveAuthorizations(entities, principal, at) {
  const live = [];
  for (const entity of Object.values(entities)) {
    if (kindOf(entity) !== "authorization") continue;
    const p = props(entity);
    if (p.principal !== principal) continue;
    if (p.revoked_at) continue;
    if (p.status === "pending" || p.status === "denied" || p.status === "revoked") continue;
    if (p.valid_from && p.valid_from > at) continue;
    if (p.valid_until && p.valid_until <= at) continue;
    live.push(entity);
  }
  return live;
}

function scopeMatches(edges, authorizationId, target) {
  return scopeSetMatches(scopesOf(edges, authorizationId), target);
}

function scopesOf(edges, authorizationId) {
  return edges
    .filter((e) => e.source === authorizationId && e.predicate === "scoped_to")
    .map((e) => e.target);
}

function grantedCapabilities(edges, authorizationId) {
  return edges
    .filter((e) => e.source === authorizationId && e.predicate === "grants")
    .map((e) => e.target);
}

function grantedBy(edges, authorizationId) {
  const edge = edges.find(
    (e) => e.source === authorizationId && e.predicate === "granted_by",
  );
  return edge ? edge.target : "";
}

function capabilityAllowsTool(entities, capabilityId, tool) {
  const cap = entities[capabilityId];
  if (!cap) return false;
  let listed = [];
  try {
    listed = JSON.parse(props(cap).tools || "[]");
  } catch {
    return false;
  }
  return listed.includes(tool);
}

function liveDelegationParent(edges, actor, occurrence) {
  if (!occurrence) return null;
  const edge = edges.find(
    (e) =>
      e.source === actor &&
      e.predicate === "delegated_by" &&
      (e.properties || {}).occurrence_id === occurrence,
  );
  return edge ? edge.target : null;
}

function kindOf(entity) {
  const k = entity.kind;
  if (k && typeof k === "object") return k.value || "";
  return k || "";
}

function props(entity) {
  return entity.properties || {};
}

function incompleteWhy(why) {
  if (!why) return true;
  return WHY_REQUIRED.some((field) => !why[field] || (Array.isArray(why[field]) && !why[field].length));
}

function deny(decision, reason) {
  return {
    allowed: false,
    actor: decision.actor,
    tool: decision.tool,
    target: decision.target,
    occurrence: decision.occurrence,
    denied_reason: reason,
    why: null,
    outcome: "deny",
  };
}
