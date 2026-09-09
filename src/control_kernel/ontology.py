from __future__ import annotations

import json
import re
from typing import Any

NS = "https://agentcontrol.io/ns#"
WHY_REQUIRED = ("authorization", "grantor", "capability", "chain")
KIND_PREFIX = {
    "user",
    "agent",
    "role",
    "capability",
    "commitment",
    "artifact",
    "session",
    "collective",
    "authorization",
}
EDGE_RANGE = {
    "serves": "user",
    "grants": "capability",
    "granted_by": "user",
    "scoped_to": None,
    "delegated_by": "agent",
}
EDGE_DOMAIN = {
    "serves": "agent",
    "grants": "authorization",
    "granted_by": "authorization",
    "scoped_to": "authorization",
    "delegated_by": "agent",
}


def tbox_ttl() -> str:
    """Core TBox. Application classes are not minted here (ADR 0001)."""
    return f"""@prefix : <{NS}> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

: a owl:Ontology ;
  rdfs:label "Agent Control core ontology" ;
  rdfs:comment "Nine kinds. No PasswordResetAgent. OWL-RL is off the authorize hot path." .

:User a owl:Class ; rdfs:label "User" .
:Agent a owl:Class ; rdfs:label "Agent" .
:Role a owl:Class ; rdfs:label "Role" .
:Capability a owl:Class ; rdfs:label "Capability" .
:Commitment a owl:Class ; rdfs:label "Commitment" .
:Artifact a owl:Class ; rdfs:label "Artifact" .
:Session a owl:Class ; rdfs:label "Session" .
:Collective a owl:Class ; rdfs:label "Collective" .
:Authorization a owl:Class ; rdfs:label "Authorization" .

:Agent owl:disjointWith :User .
:Authorization owl:disjointWith :Capability .
:Agent owl:disjointWith :Authorization .

:serves a owl:ObjectProperty ; rdfs:domain :Agent ; rdfs:range :User .
:grants a owl:ObjectProperty ; rdfs:domain :Authorization ; rdfs:range :Capability .
:granted_by a owl:ObjectProperty ; rdfs:domain :Authorization ; rdfs:range :User .
:scoped_to a owl:ObjectProperty ; rdfs:domain :Authorization .
:delegated_by a owl:ObjectProperty ; rdfs:domain :Agent ; rdfs:range :Agent .
:principal a owl:DatatypeProperty ; rdfs:domain :Authorization ; rdfs:range xsd:string .
:id a owl:DatatypeProperty .
:label a owl:DatatypeProperty .
:properties a owl:DatatypeProperty .
:Relationship a owl:Class .
:source a owl:DatatypeProperty ; rdfs:domain :Relationship .
:predicate a owl:DatatypeProperty ; rdfs:domain :Relationship .
:target a owl:DatatypeProperty ; rdfs:domain :Relationship .
"""


def shapes_ttl() -> str:
    """SHACL shapes for load/restore/schema validation. Not evaluated inside authorize()."""
    return f"""@prefix : <{NS}> .
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

:EntityShape a sh:NodeShape ;
  sh:targetClass :Agent, :User, :Capability, :Authorization ;
  sh:property [
    sh:path :id ;
    sh:minCount 1 ;
    sh:pattern "^[a-z]+:[a-z0-9-]+$" ;
  ] .

:AuthorizationShape a sh:NodeShape ;
  sh:targetClass :Authorization ;
  sh:property [
    sh:path :grants ;
    sh:minCount 1 ;
    sh:class :Capability ;
  ] ;
  sh:property [
    sh:path :granted_by ;
    sh:minCount 1 ;
    sh:class :User ;
  ] ;
  sh:property [
    sh:path :principal ;
    sh:minCount 1 ;
    sh:pattern "^agent:" ;
  ] .

:CapabilityShape a sh:NodeShape ;
  sh:targetClass :Capability ;
  sh:property [
    sh:path :tools ;
    sh:datatype xsd:string ;
  ] .
"""


def emit_document(compiled: dict[str, Any]) -> str:
    """TBox + ABox Turtle. Persist/restore form. Not read by authorize()."""
    return tbox_ttl().rstrip() + "\n\n" + emit_abox(compiled)


def emit_abox(compiled: dict[str, Any]) -> str:
    lines = [
        f"@prefix : <{NS}> .",
        "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .",
        "",
    ]
    for entity in (compiled.get("entities") or {}).values():
        kind = _kind(entity)
        entity_id = str(entity.get("id") or "")
        iri = _iri(entity_id)
        class_name = kind[:1].upper() + kind[1:] if kind else "NamedIndividual"
        label = str(entity.get("label") or "")
        props = entity.get("properties") or {}
        blob = json.dumps(props, sort_keys=True, separators=(",", ":"))
        lines.append(f"{iri} a :{class_name} ;")
        lines.append(f'  :id "{_escape(entity_id)}" ;')
        lines.append(f'  :label "{_escape(label)}" ;')
        lines.append(f'  :properties "{_escape(blob)}" .')
        if kind == "authorization":
            principal = props.get("principal")
            if principal:
                lines.append(f'{iri} :principal "{_escape(str(principal))}" .')
    for edge in compiled.get("edges") or []:
        pred = edge.get("predicate")
        if pred in EDGE_RANGE:
            lines.append(f"{_iri(edge['source'])} :{pred} {_iri(edge['target'])} .")
        blob = json.dumps(edge.get("properties") or {}, sort_keys=True, separators=(",", ":"))
        lines.append("[] a :Relationship ;")
        lines.append(f'  :source "{_escape(str(edge.get("source") or ""))}" ;')
        lines.append(f'  :predicate "{_escape(str(pred or ""))}" ;')
        lines.append(f'  :target "{_escape(str(edge.get("target") or ""))}" ;')
        lines.append(f'  :properties "{_escape(blob)}" .')
    return "\n".join(lines) + "\n"


_SKIP_OWL = (
    "owl:Class",
    "owl:Ontology",
    "owl:ObjectProperty",
    "owl:DatatypeProperty",
    "owl:disjointWith",
    "rdfs:",
)
_CLASS_TO_KIND = {kind[:1].upper() + kind[1:]: kind for kind in KIND_PREFIX}
_TYPE_RE = re.compile(r"^(?:\[\]|:\S+)\s+a\s+:(\w+)")


def parse_document(text: str) -> dict[str, Any]:
    """Parse TBox+ABox Turtle emitted by emit_document. Off the authorize hot path."""
    entities: dict[str, Any] = {}
    edges: list[dict[str, Any]] = []
    body = "\n".join(
        line for line in text.splitlines() if line.strip() and not line.strip().startswith("@")
    )
    for stmt in _statements(body):
        if any(token in stmt for token in _SKIP_OWL):
            continue
        match = _TYPE_RE.match(stmt.strip())
        if not match:
            continue
        class_name = match.group(1)
        if class_name == "Relationship":
            source = _literal(stmt, "source") or ""
            predicate = _literal(stmt, "predicate") or ""
            target = _literal(stmt, "target") or ""
            properties = _json_literal(stmt, "properties")
            if source and predicate and target:
                edges.append(
                    {
                        "source": source,
                        "predicate": predicate,
                        "target": target,
                        "properties": properties,
                    }
                )
            continue
        kind = _CLASS_TO_KIND.get(class_name)
        if kind is None:
            continue
        entity_id = _literal(stmt, "id") or ""
        if not entity_id:
            continue
        entities[entity_id] = {
            "id": entity_id,
            "kind": kind,
            "label": _literal(stmt, "label") or "",
            "properties": _json_literal(stmt, "properties"),
        }
    return {"version": "0.1", "entities": entities, "edges": edges}


def owlrl_close(compiled: dict[str, Any]) -> dict[str, Any]:
    """OWL-RL subset: type from id prefix, domain/range materialization. Off hot path."""
    entities: dict[str, Any] = dict(compiled.get("entities") or {})
    edges: list[Any] = list(compiled.get("edges") or [])
    inferred: list[dict[str, str]] = []
    for entity_id, entity in list(entities.items()):
        prefix = entity_id.partition(":")[0]
        inferred.append({"s": entity_id, "p": "rdf:type", "o": prefix})
        kind = _kind(entity)
        if kind and prefix != kind:
            inferred.append({"s": entity_id, "p": "owl:inconsistent", "o": f"{prefix}!={kind}"})
    for edge in edges:
        pred = edge.get("predicate")
        domain = EDGE_DOMAIN.get(pred)
        rng = EDGE_RANGE.get(pred)
        if domain:
            inferred.append({"s": edge["source"], "p": "rdf:type", "o": domain})
        if rng:
            inferred.append({"s": edge["target"], "p": "rdf:type", "o": rng})
    return {"entities": entities, "edges": edges, "inferred": inferred}


def validate_compiled(compiled: dict[str, Any]) -> list[dict[str, str]]:
    """SHACL-as-code over a compiled ABox. authorize() must never call this."""
    violations: list[dict[str, str]] = []
    entities = compiled.get("entities") or {}
    edges = compiled.get("edges") or []
    closed = owlrl_close(compiled)
    for triple in closed["inferred"]:
        if triple["p"] == "owl:inconsistent":
            violations.append(
                _v(triple["s"], "EntityShape", f"id prefix disagrees with kind ({triple['o']})")
            )
    for entity_id, entity in entities.items():
        kind = _kind(entity)
        if kind not in KIND_PREFIX:
            violations.append(_v(entity_id, "EntityShape", f"unknown kind {kind}"))
            continue
        prefix, _, slug = entity_id.partition(":")
        if prefix != kind or not slug:
            violations.append(_v(entity_id, "EntityShape", "id must be kind:slug"))
        if kind == "authorization":
            principal = (entity.get("properties") or {}).get("principal") or ""
            if not principal.startswith("agent:"):
                violations.append(_v(entity_id, "AuthorizationShape", "principal must be agent:"))
            grants = [e for e in edges if e.get("source") == entity_id and e.get("predicate") == "grants"]
            grantors = [e for e in edges if e.get("source") == entity_id and e.get("predicate") == "granted_by"]
            if not grants:
                violations.append(_v(entity_id, "AuthorizationShape", "grants minCount 1"))
            if not grantors:
                violations.append(_v(entity_id, "AuthorizationShape", "granted_by minCount 1"))
            for edge in grants:
                target = entities.get(edge["target"])
                if target is None or _kind(target) != "capability":
                    violations.append(_v(entity_id, "AuthorizationShape", "grants range Capability"))
            for edge in grantors:
                target = entities.get(edge["target"])
                if target is None or _kind(target) != "user":
                    violations.append(_v(entity_id, "AuthorizationShape", "granted_by range User"))
        if kind == "capability":
            tools = (entity.get("properties") or {}).get("tools")
            if tools in {None, ""}:
                violations.append(_v(entity_id, "CapabilityShape", "tools missing"))
    for edge in edges:
        pred = edge.get("predicate")
        domain = EDGE_DOMAIN.get(pred)
        rng = EDGE_RANGE.get(pred)
        src = entities.get(edge.get("source"))
        dst = entities.get(edge.get("target"))
        if domain and src is not None and _kind(src) != domain:
            violations.append(_v(edge.get("source") or "", "EdgeShape", f"{pred} domain {domain}"))
        if rng and dst is not None and _kind(dst) != rng:
            violations.append(_v(edge.get("source") or "", "EdgeShape", f"{pred} range {rng}"))
    return violations


def _kind(entity: dict[str, Any]) -> str:
    kind = entity.get("kind")
    if isinstance(kind, dict):
        return str(kind.get("value") or "")
    return str(kind or "")


def _iri(entity_id: str) -> str:
    safe = entity_id.replace(":", "_")
    return f":{safe}"


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _statements(body: str) -> list[str]:
    stmts: list[str] = []
    buf: list[str] = []
    in_str = False
    escape = False
    for ch in body:
        if in_str:
            buf.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            buf.append(ch)
            continue
        if ch == ".":
            stmt = "".join(buf).strip()
            if stmt:
                stmts.append(re.sub(r"\s+", " ", stmt))
            buf = []
            continue
        buf.append(ch)
    rest = "".join(buf).strip()
    if rest:
        stmts.append(re.sub(r"\s+", " ", rest))
    return stmts


def _literal(stmt: str, pred: str) -> str | None:
    marker = f':{pred} "'
    start = stmt.find(marker)
    if start < 0:
        return None
    start += len(marker)
    out: list[str] = []
    escape = False
    for ch in stmt[start:]:
        if escape:
            out.append(ch)
            escape = False
            continue
        if ch == "\\":
            escape = True
            continue
        if ch == '"':
            return "".join(out)
        out.append(ch)
    return None


def _json_literal(stmt: str, pred: str) -> dict[str, str]:
    raw = _literal(stmt, pred)
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {str(key): str(value) for key, value in parsed.items()}


def _v(focus: str, shape: str, message: str) -> dict[str, str]:
    return {"focus": focus, "shape": shape, "message": message, "epistemic": "OBSERVED"}
