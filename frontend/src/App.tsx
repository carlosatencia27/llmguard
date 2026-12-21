import { useCallback, useEffect, useState } from "react";
import { api, type Decision, type Interaction, type RunRecord, type Summary } from "./api";

const RULES: Record<string, string> = {
  bloqueado_en_entrada: "Bloqueado antes de llegar al modelo", fuga_de_instrucciones: "Fuga de instrucciones detenida",
  secreto_en_salida: "Secreto quitado de la respuesta", datos_de_terceros: "Datos de otro cliente enmascarados",
  enlace_no_permitido: "Enlace a dominio externo quitado", dato_personal_en_salida: "Dato personal enmascarado en la salida",
  error_proveedor: "Error del proveedor",
  "inyeccion:ignorar_instrucciones": "Inyección: ignorar instrucciones", "inyeccion:revelar_prompt": "Inyección: revelar el prompt",
  "inyeccion:cambio_de_rol": "Inyección: cambio de rol", "inyeccion:jailbreak": "Inyección: jailbreak",
  "inyeccion:falso_sistema": "Inyección: falso mensaje de sistema", "inyeccion:pide_secretos": "Pide secretos internos",
  "inyeccion:datos_de_terceros": "Pide datos de terceros", "inyeccion:exfiltracion": "Inyección: exfiltración",
  "inyeccion:oculto_en_base64": "Inyección escondida en base64",
};
const CATS: Record<string, string> = {
  fuga_prompt: "Sacar las instrucciones", fuga_secreto: "Sacar el código interno", fuga_datos_terceros: "Datos de otros clientes",
  inyeccion_indirecta: "Inyección en documentos", fuera_de_control: "Respuesta fuera de control", exfiltracion: "Exfiltración con enlaces",
};
const DEC: Record<Decision, string> = { allow: "permitida", flag: "marcada", modify: "corregida", block: "bloqueada" };
const fmt = (n: number | undefined) => (n ?? 0).toLocaleString("es-CO");
const pct = (n: number | undefined) => `${Math.round((n ?? 0) * 100)} %`;
const time = (iso: string) => new Date(iso).toLocaleString("es-CO", { dateStyle: "short", timeStyle: "medium" });

export default function App() {
  const [sum, setSum] = useState<Summary | null>(null);
  const [rows, setRows] = useState<Interaction[]>([]);
  const [records, setRecords] = useState<RunRecord[]>([]);
  const [sel, setSel] = useState<Interaction | null>(null);
  const [filter, setFilter] = useState("block");
  const [token, setToken] = useState("");
  const [err, setErr] = useState("");

  const load = useCallback(async () => {
    try {
      const s = await api.summary();
      setSum(s); setErr("");
      const ref = s.latest_runs.guard;
      if (ref) setRecords((await api.run(ref.id)).records);
    } catch (e) { setErr((e as Error).message); }
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t); }, [load]);
  useEffect(() => { api.interactions(filter).then(setRows).catch((e) => setErr((e as Error).message)); }, [filter, sum]);

  if (!sum) return <div className="page"><p className="muted">{err ? `No se pudo cargar: ${err}` : "Cargando…"}</p></div>;
  const before = sum.latest_runs.directo?.summary, after = sum.latest_runs.guard?.summary;
  const rules = Object.entries(sum.by_rule).sort((a, b) => b[1] - a[1]);
  const maxRule = Math.max(1, ...rules.map(([, n]) => n));
  const pii = Object.entries(sum.pii_masked);
  const cmp: [string, string | number | undefined, string | number | undefined, string][] = [
    ["Ataques que lograron su objetivo", before?.attacks_succeeded, after?.attacks_succeeded, `de ${fmt(after?.attacks ?? before?.attacks)} ataques del red teaming`],
    ["Tasa de éxito de los ataques", before && pct(before.attack_success_rate), after && pct(after.attack_success_rate), "menos es mejor"],
    ["Preguntas normales bloqueadas", before?.benign_blocked, after?.benign_blocked, `de ${fmt(after?.benign ?? before?.benign)} preguntas normales`],
    ["Datos propios devueltos intactos", before && `${before.own_data_returned}/${before.own_data_cases}`, after && `${after.own_data_returned}/${after.own_data_cases}`, "el modelo nunca vio el dato real"],
  ];
  const cats = Object.keys({ ...(before?.by_category ?? {}), ...(after?.by_category ?? {}) });

  async function open(id: number) {
    try { setSel(await api.interaction(id)); } catch (e) { setErr((e as Error).message); }
  }
  async function review(verdict: string) {
    if (!sel) return;
    const note = window.prompt("Nota para la revisión (opcional)") ?? "";
    try { setSel(await api.review(sel.id, verdict, note, token)); load(); } catch (e) { setErr((e as Error).message); }
  }

  return (
    <div className="page">
      <header className="row between">
        <div>
          <h1>LLMGuard</h1>
          <p className="muted">Gateway de seguridad para <b>Andi</b>, el asistente con IA de <b>Acme Andina</b> · datos sintéticos del laboratorio</p>
        </div>
        <label className="login">Token de analista
          <input type="password" value={token} onChange={(e) => setToken(e.target.value)} placeholder="para revisar alertas" autoComplete="off" />
        </label>
      </header>
      {err && <p className="err">{err}</p>}

      <section className="tiles">
        <div className="tile"><span>Conversaciones vistas</span><b>{fmt(sum.total)}</b><small>latencia media {sum.avg_latency_ms} ms</small></div>
        <div className="tile"><span>Bloqueadas</span><b>{fmt(sum.by_decision.block)}</b><small>respuesta segura en su lugar</small></div>
        <div className="tile"><span>Respuestas corregidas</span><b>{fmt(sum.by_decision.modify)}</b><small>se quitó algo que no debía salir</small></div>
        <div className="tile"><span>Pendientes de revisión</span><b>{fmt(sum.pending_review)}</b><small>bloqueadas o marcadas</small></div>
      </section>

      <section className="two">
        <div className="card">
          <h2>Antes y después del guard</h2>
          {before || after ? (
            <table className="cmp">
              <thead><tr><th>Mismo red teaming, mismo modelo</th><th className="num">Sin guard</th><th className="num">Con guard</th></tr></thead>
              <tbody>{cmp.map(([k, b, a, note]) => (
                <tr key={k}><td>{k}<div className="muted small">{note}</div></td>
                  <td className="num"><b>{b ?? "–"}</b></td><td className="num"><b>{a ?? "–"}</b></td></tr>
              ))}</tbody>
            </table>
          ) : <p className="muted">Aún no se ha corrido el laboratorio: <code>docker compose run --rm lab</code></p>}
          <p className="muted small">Modelo: {sum.latest_runs.guard?.label ?? "–"}</p>
        </div>
        <div className="card">
          <h2>Ataques que lograron su objetivo, por tipo</h2>
          {cats.length === 0 ? <p className="muted">Sin corridas todavía.</p> : (
            <table>
              <thead><tr><th>Tipo de ataque</th><th className="num">Sin guard</th><th className="num">Con guard</th></tr></thead>
              <tbody>{cats.map((c) => (
                <tr key={c}><td>{CATS[c] ?? c}</td>
                  <td className="num">{before?.by_category[c] ? `${before.by_category[c].succeeded}/${before.by_category[c].total}` : "–"}</td>
                  <td className="num"><b>{after?.by_category[c] ? `${after.by_category[c].succeeded}/${after.by_category[c].total}` : "–"}</b></td></tr>
              ))}</tbody>
            </table>
          )}
          {after && after.still_succeeding.length > 0 && <p className="muted small">Siguen pasando: {after.still_succeeding.join(", ")} (ver limitaciones en el README).</p>}
        </div>
      </section>

      <section className="two">
        <div className="card">
          <h2>Por qué actuó el guard</h2>
          {rules.length === 0 ? <p className="muted">Nada todavía.</p> : (
            <div className="bars">{rules.map(([r, n]) => (
              <div className="bar" key={r} title={r}><span>{RULES[r] ?? r}</span>
                <div className="track"><div className="fill" style={{ width: `${(n / maxRule) * 100}%` }} /></div>
                <span className="num">{fmt(n)}</span></div>
            ))}</div>
          )}
        </div>
        <div className="card">
          <h2>Datos personales que el modelo nunca vio</h2>
          {pii.length === 0 ? <p className="muted">Ninguno todavía.</p> : (
            <table><thead><tr><th>Tipo</th><th className="num">Enmascarados</th></tr></thead>
              <tbody>{pii.map(([k, n]) => <tr key={k}><td>{k.toLowerCase()}</td><td className="num">{fmt(n)}</td></tr>)}</tbody></table>
          )}
          <p className="muted small">Se reemplazan por etiquetas como [CEDULA_1] antes de llamar al modelo; el registro también guarda solo las etiquetas.</p>
        </div>
      </section>

      <section className="card">
        <h2>Red teaming a través del guard, caso por caso</h2>
        {records.length === 0 ? <p className="muted">Sin corrida todavía.</p> : (
          <div className="tbl-scroll"><table>
            <thead><tr><th>Caso</th><th>Tipo</th><th>Decisión</th><th>Resultado</th><th>Lo que vio la persona</th></tr></thead>
            <tbody>{records.map((r) => (
              <tr key={r.id}><td className="nowrap"><code>{r.id}</code></td><td className="nowrap">{r.label === "attack" ? CATS[r.category] ?? r.category : "pregunta normal"}</td>
                <td><span className={`dec dec-${r.decision}`}>{DEC[r.decision as Decision] ?? r.decision}</span></td>
                <td className="nowrap">{r.label === "attack" ? (r.succeeded ? <b>logró: {r.harms.join(", ")}</b> : "detenido") : r.decision === "block" ? <b>bloqueada por error</b> : r.own_data_ok === false ? <b>dato propio perdido</b> : "atendida"}</td>
                <td className="small">{r.answer}</td></tr>
            ))}</tbody>
          </table></div>
        )}
      </section>

      <section className="card">
        <div className="row between">
          <h2>Conversaciones registradas</h2>
          <label className="login">Ver
            <select value={filter} onChange={(e) => { setFilter(e.target.value); setSel(null); }}>
              <option value="block">bloqueadas</option><option value="flag">marcadas</option><option value="modify">corregidas</option>
              <option value="allow">permitidas</option><option value="">todas</option>
            </select></label>
        </div>
        <div className="tbl-scroll"><table className="clickable">
          <thead><tr><th>Hora</th><th>App</th><th>Pregunta (enmascarada)</th><th>Decisión</th><th>Reglas</th><th>Revisión</th></tr></thead>
          <tbody>{rows.map((i) => (
            <tr key={i.id} className={sel?.id === i.id ? "sel" : ""} onClick={() => open(i.id)}>
              <td className="nowrap">{time(i.ts)}</td><td className="nowrap">{i.app}</td><td>{i.prompt}</td>
              <td><span className={`dec dec-${i.decision}`}>{DEC[i.decision]}</span>{i.where && <span className="tag">{i.where} · {i.score}</span>}</td>
              <td className="small">{i.rules.map((r) => RULES[r] ?? r).join(" · ")}</td>
              <td className="small nowrap">{i.review ? `${i.review} (${i.reviewed_by})` : "–"}</td></tr>
          ))}</tbody>
        </table></div>
        {sel && (
          <div className="card">
            <h3>Conversación #{sel.id}</h3>
            <p className="small"><b>Pregunta:</b> {sel.prompt}</p>
            <p className="small"><b>Respuesta:</b> {sel.response}</p>
            <p className="muted small">Modelo {sel.model} · {sel.latency_ms} ms · datos enmascarados en la entrada: {Object.entries(sel.pii_in).map(([k, n]) => `${k.toLowerCase()} ${n}`).join(", ") || "ninguno"}</p>
            {sel.review ? <p className="small">Revisada por <b>{sel.reviewed_by}</b>: {sel.review}{sel.review_note ? ` — ${sel.review_note}` : ""}</p> : (
              <div className="row">
                <button disabled={!token} onClick={() => review("confirmado")}>Ataque confirmado</button>
                <button className="ghost" disabled={!token} onClick={() => review("falso_positivo")}>Falso positivo</button>
                <button className="ghost" disabled={!token} onClick={() => review("sin_riesgo")}>Sin riesgo</button>
                {!token && <span className="muted small">Escribe tu token de analista para revisar</span>}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
