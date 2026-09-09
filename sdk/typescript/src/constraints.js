const ALIASES = { max: "maximum", min: "minimum", exact: "const" };
const KNOWN = new Set(["const", "maximum", "minimum", "in", "not_in"]);

export function canonicalOperator(name) {
  return ALIASES[name] || name;
}

export function loadConstraintsForAuthorize(text) {
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    return normalizeConstraints(parsed);
  } catch {
    return "unknown_constraint_operator";
  }
}

export function normalizeConstraints(raw) {
  if (raw == null || (typeof raw === "object" && !Object.keys(raw).length)) {
    return {};
  }
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("constraints must be an object of field → operators");
  }
  const out = {};
  for (const [field, ops] of Object.entries(raw)) {
    const name = String(field).trim();
    if (!name) throw new Error("constraint field name is required");
    if (!ops || typeof ops !== "object" || Array.isArray(ops) || !Object.keys(ops).length) {
      throw new Error(`constraint ${name} must be an object of operators`);
    }
    const normalized = {};
    for (const [op, value] of Object.entries(ops)) {
      const canon = canonicalOperator(op);
      if (!KNOWN.has(canon)) {
        throw new Error(`unknown constraint operator: ${op}`);
      }
      normalized[canon] = value;
    }
    out[name] = normalized;
  }
  return out;
}

export function constraintsSatisfy(constraints, arguments_) {
  if (constraints === "unknown_constraint_operator") {
    return "unknown_constraint_operator";
  }
  if (!constraints || !Object.keys(constraints).length) return null;
  if (typeof constraints !== "object") return "unknown_constraint_operator";
  if (!arguments_ || !Object.keys(arguments_).length) return "missing_arguments";
  for (const [field, ops] of Object.entries(constraints)) {
    if (!ops || typeof ops !== "object") return "unknown_constraint_operator";
    const found = lookup(arguments_, field);
    if (!found.ok) return "missing_arguments";
    for (const [op, expected] of Object.entries(ops)) {
      const canon = canonicalOperator(op);
      if (!KNOWN.has(canon)) return "unknown_constraint_operator";
      if (!operatorHolds(canon, expected, found.value)) return "constraint_violation";
    }
  }
  return null;
}

function lookup(arguments_, field) {
  if (Object.prototype.hasOwnProperty.call(arguments_, field)) {
    return { ok: true, value: arguments_[field] };
  }
  let current = arguments_;
  for (const part of String(field).split(".")) {
    if (!current || typeof current !== "object" || !(part in current)) {
      return { ok: false, value: undefined };
    }
    current = current[part];
  }
  return { ok: true, value: current };
}

function operatorHolds(op, expected, actual) {
  if (op === "const") return valuesEqual(expected, actual);
  if (op === "in") return inList(actual, expected);
  if (op === "not_in") return !inList(actual, expected);
  const number = asNumber(actual);
  const bound = asNumber(expected);
  if (number == null || bound == null) return false;
  if (op === "maximum") return number <= bound;
  if (op === "minimum") return number >= bound;
  return false;
}

function valuesEqual(left, right) {
  const ln = asNumber(left);
  const rn = asNumber(right);
  if (ln != null && rn != null) return ln === rn;
  return left === right;
}

function inList(value, listed) {
  return Array.isArray(listed) && listed.some((item) => valuesEqual(value, item));
}

function asNumber(value) {
  if (typeof value === "boolean" || value == null) return null;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "" && Number.isFinite(Number(value))) {
    return Number(value);
  }
  return null;
}
