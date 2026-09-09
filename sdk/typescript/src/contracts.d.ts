export interface AgentContract {
  kind: "AgentContract";
  id: string;
  capabilities: string[];
  capability_policy: string;
}

export interface TaskContract {
  kind: "TaskContract";
  id: string;
  required: string[];
  optional: string[];
  forbidden: string[];
}

export interface TaskOutcome {
  result: "PASS" | "PARTIAL" | "FAIL" | "UNKNOWN";
  verified: number;
  required: number;
  failed: string[];
  unknown: string[];
}

export declare function parseAgentContract(doc: Record<string, unknown>): AgentContract;
export declare function parseTaskContract(doc: Record<string, unknown>): TaskContract;
export declare function verifyTask(
  required: string[],
  evidence: Record<string, boolean | null | undefined>,
  forbidden?: string[],
): TaskOutcome;
