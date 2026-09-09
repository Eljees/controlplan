export type Outcome = "allow" | "deny" | "confirm";

export interface Why {
  authorization: string;
  grantor: string;
  capability: string;
  chain: string[];
  mode: string;
  scope: string[];
  constraints: Record<string, Record<string, unknown>>;
  lifetime: "durable" | "session";
  session: string | null;
  valid_from: string | null;
  valid_until: string | null;
}

export interface Decision {
  allowed: boolean;
  actor: string;
  tool: string;
  target: string | null;
  occurrence: string | null;
  denied_reason: string | null;
  why: Why | null;
  outcome: Outcome;
}

export interface CompiledEntity {
  id: string;
  kind: string;
  label: string;
  properties?: Record<string, string>;
}

export interface CompiledEdge {
  source: string;
  predicate: string;
  target: string;
  properties?: Record<string, string>;
}

export interface CompiledSnapshot {
  entities: Record<string, CompiledEntity>;
  edges: CompiledEdge[];
}

export interface AuthorizeRequest {
  actor: string;
  tool: string;
  target?: string | null;
  occurrence?: string | null;
  arguments?: Record<string, unknown> | null;
  at?: string;
}

export declare function normalizeTool(toolName: string): string;
export declare function finalizeDecision(decision: Decision): Decision;
export declare function authorize(
  snapshot: CompiledSnapshot,
  request: AuthorizeRequest,
  at?: string,
): Decision;
