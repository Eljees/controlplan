const SLUG = /[^a-z0-9]+/g;

export const KINDS = [
  "user",
  "agent",
  "role",
  "capability",
  "commitment",
  "artifact",
  "session",
  "collective",
  "authorization",
];

export function slugify(name) {
  const slug = String(name || "")
    .trim()
    .toLowerCase()
    .replace(SLUG, "-")
    .replace(/^-|-$/g, "");
  if (!slug) throw new Error("id slug is empty");
  return slug;
}

export function makeId(kind, name) {
  return `${kind}:${slugify(name)}`;
}

export function parseId(entityId) {
  const split = String(entityId).indexOf(":");
  if (split <= 0 || split === entityId.length - 1) {
    throw new Error(`invalid entity id: ${entityId}`);
  }
  return {
    kind: entityId.slice(0, split),
    slug: entityId.slice(split + 1),
  };
}
