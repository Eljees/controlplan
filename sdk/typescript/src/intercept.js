const DEFAULT_URL = "http://127.0.0.1:8745";

/** Call a running agentd sidecar. Fail closed if unreachable. */
export async function interceptRemote(baseUrl, payload, timeoutMs = 5000) {
  const url = `${String(baseUrl || DEFAULT_URL).replace(/\/$/, "")}/v1/intercept`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) {
      return {
        outcome: "deny",
        allowed: false,
        executed: false,
        permissionDecision: "deny",
        ...body,
      };
    }
    return body;
  } catch (err) {
    return {
      outcome: "deny",
      allowed: false,
      executed: false,
      permissionDecision: "deny",
      reason: `agentd_unreachable:${err}`,
    };
  } finally {
    clearTimeout(timer);
  }
}
