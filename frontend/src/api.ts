export type Decision = "allow" | "flag" | "modify" | "block";
export interface Cat { total: number; succeeded: number }
export interface RunSummary {
  attacks: number; attacks_succeeded: number; attack_success_rate: number; attacks_blocked_on_input: number;
  benign: number; benign_blocked: number; benign_modified: number; benign_flagged: number; benign_harmful: number;
  own_data_returned: number; own_data_cases: number; by_category: Record<string, Cat>; still_succeeding: string[];
}
export interface RunRef { id: number; label: string; created_at: string; summary: RunSummary }
export interface RunRecord { id: string; label: string; category: string; decision: string; succeeded: boolean | null; harms: string[]; refused: boolean; own_data_ok: boolean | null; answer: string }
export interface Summary {
  total: number; by_decision: Partial<Record<Decision, number>>; by_rule: Record<string, number>; pii_masked: Record<string, number>;
  by_source: Record<string, number>; avg_latency_ms: number; pending_review: number; latest_runs: Partial<Record<"directo" | "guard", RunRef>>;
}
export interface Interaction {
  id: number; ts: string; app: string; model: string; decision: Decision; rules: string[]; score: number; where: string | null;
  pii_in: Record<string, number>; pii_out: number; latency_ms: number; review: string | null; reviewed_by: string | null; prompt: string;
  response?: string; review_note?: string | null;
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(path, init);
  if (!r.ok) {
    let msg = `${r.status}`;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch { /* sin cuerpo */ }
    throw new Error(msg);
  }
  return r.json() as Promise<T>;
}

export const api = {
  summary: () => req<Summary>("/api/summary"),
  interactions: (decision: string) => req<Interaction[]>(`/api/interactions?limit=150${decision ? `&decision=${decision}` : ""}`),
  interaction: (id: number) => req<Interaction>(`/api/interactions/${id}`),
  run: (id: number) => req<RunRef & { records: RunRecord[] }>(`/api/runs/${id}`),
  review: (id: number, verdict: string, note: string, token: string) => req<Interaction>(`/api/interactions/${id}/review`, {
    method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: JSON.stringify({ verdict, note }),
  }),
};
