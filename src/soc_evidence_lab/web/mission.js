const STORAGE_PREFIX = "soc-evidence-lab.mission.v2.";
const LEGACY_KEY = "soc-evidence-lab.mission.v1";
const $ = selector => document.querySelector(selector);
const actionNames = { auth_failure: "Acceso fallido", auth_success: "Acceso correcto", created: "Creado", modified: "Modificado", deleted: "Eliminado", renamed: "Renombrado", write_access: "Derecho de escritura", delete_access: "Derecho DELETE" };
const aiEventFields = ["id", "timestamp", "utc", "platform", "source", "category", "action", "actor", "host", "ip", "path", "previous_path", "process", "detail"];
let catalog = [];
let session = null;
let aiConfigured = false;
let aiRequestVersion = 0;

function add(parent, tag, value, className = "") { const element = document.createElement(tag); element.textContent = value ?? ""; if (className) element.className = className; parent.append(element); return element; }
function setStatus(message, error = false) { $("#missionStatus").textContent = message; $("#missionStatus").classList.toggle("error", error); }
function shownTime(event) { return new Date(Number(event.timestamp) * 1000).toLocaleString("es-ES", session?.data?.learning ? { timeZone: "UTC" } : {}) + (session?.data?.learning ? " UTC" : ""); }
function objectOf(event) { return event.path || event.ip || event.detail || "Sin objeto"; }
function savedKey(missionId) { return STORAGE_PREFIX + missionId; }
function updateSavedControls() {
  let exists = false;
  try { exists = !!localStorage.getItem(savedKey($("#missionSelect").value)); } catch { /* El almacenamiento puede estar desactivado. */ }
  $("#resumeMission").hidden = !exists; $("#deleteMissionProgress").hidden = !exists;
}
function visibleEvents() {
  if (!session) return [];
  const ids = new Set(session.data.stages.slice(0, session.unlocked).flatMap(stage => stage.event_ids));
  const category = $("#missionCategory").value;
  const search = $("#missionSearch").value.trim().toLocaleLowerCase("es-ES");
  return session.data.events.filter(event => ids.has(event.id) && (category === "all" || event.category === category) && [event.id, event.actor, event.ip, event.path, event.process, event.source, event.action].some(value => String(value || "").toLocaleLowerCase("es-ES").includes(search))).sort((a, b) => Number(a.timestamp) - Number(b.timestamp));
}
function save() {
  if (!session) return;
  try { localStorage.setItem(savedKey(session.data.mission.id), JSON.stringify(session)); $("#saveState").textContent = "Progreso guardado en este navegador"; updateSavedControls(); }
  catch { $("#saveState").textContent = "No se pudo guardar en este navegador"; }
}
function updateAiButton() { $("#reviewMissionAi").disabled = !aiConfigured || !session || !$("#missionAiConsent").checked; }
function clearAiReview() {
  aiRequestVersion++;
  $("#missionAiConsent").checked = false;
  $("#missionAiFeedback").replaceChildren();
  $("#missionAiFeedback").hidden = true;
  updateAiButton();
}
function invalidateReview() { if (!session) return; session.review = null; $("#missionFeedback").hidden = true; $("#downloadReport").disabled = true; clearAiReview(); }
function setView(view) {
  if (!session) return;
  session.view = view;
  $("#missionPanorama").hidden = view !== "panorama";
  $("#missionInvestigation").hidden = view !== "investigation";
  for (const [selector, active] of [["#missionPanoramaButton", view === "panorama"], ["#missionInvestigationButton", view === "investigation"]]) { $(selector).classList.toggle("active", active); $(selector).setAttribute("aria-pressed", String(active)); }
  save();
}
function renderStages() {
  const root = $("#missionStages"); root.replaceChildren();
  for (const [index, stage] of session.data.stages.entries()) {
    const unlocked = index < session.unlocked;
    const card = add(root, "article", "", `mission-stage${unlocked ? "" : " locked"}`);
    add(card, "span", `${String(index + 1).padStart(2, "0")} / ${stage.source}`);
    add(card, "h3", stage.title); add(card, "p", stage.prompt);
    const button = add(card, "button", unlocked ? (stage.event_ids.length ? `${stage.event_ids.length} eventos disponibles` : "Documentos disponibles abajo") : index === session.unlocked ? "Consultar fuente" : "Consulta primero la fuente anterior", unlocked ? "button-quiet" : "button-secondary");
    button.type = "button"; button.disabled = unlocked || index !== session.unlocked;
    if (!button.disabled) button.addEventListener("click", () => { session.unlocked++; invalidateReview(); renderStages(); renderEvents(); renderProgress(); save(); setStatus(`${stage.source}: ${stage.event_ids.length} eventos incorporados a la investigación.`); });
  }
  renderLearning();
}
function renderProgress() { $("#missionProgress").textContent = `${session.unlocked} de ${session.data.stages.length} fuentes consultadas · ${session.evidence.length} evidencias citadas`; }
function renderMetrics(events) {
  const root = $("#missionMetrics"); root.replaceChildren();
  for (const [label, count] of [["Eventos visibles", events.length], ["Accesos fallidos", events.filter(e => e.action === "auth_failure").length], ["Accesos correctos", events.filter(e => e.action === "auth_success").length], ["Actividad de archivos", events.filter(e => e.category === "file").length]]) { const card = add(root, "div", "", "metric"); add(card, "span", label); add(card, "strong", String(count)); }
}
function toggleEvidence(id, checked) {
  const selected = new Set(session.evidence);
  if (checked) selected.add(id); else selected.delete(id);
  session.evidence = [...selected]; invalidateReview(); renderEvidenceSummary(); renderEvents(); renderProgress(); save();
}
function selectAvailableEvidence() {
  if (!session) return;
  const available = new Set(session.data.stages.slice(0, session.unlocked).flatMap(stage => stage.event_ids));
  session.evidence = session.data.events.filter(event => available.has(event.id)).map(event => event.id);
  invalidateReview(); renderEvents(); renderProgress(); save();
  setStatus(`${session.evidence.length} eventos disponibles seleccionados como evidencia.`);
}
function clearEvidence() {
  if (!session) return;
  session.evidence = [];
  invalidateReview(); renderEvents(); renderProgress(); save();
  setStatus("Selección de evidencias vaciada.");
}
function renderEvidenceSummary() { $("#missionEvidenceSummary").textContent = session.evidence.length ? session.evidence.join(" · ") : "Aún no has marcado eventos."; }
function selectEvent(id) { session.selectedId = id; renderEvents(); setView("investigation"); save(); }
function renderDetail(events) {
  const event = events.find(item => item.id === session.selectedId);
  $("#missionDetailTitle").textContent = event ? `${actionNames[event.action] || event.action} · ${event.id}` : "Selecciona un evento";
  $("#missionRaw").textContent = event?.raw || "Aquí aparecerá el registro original.";
  const fields = $("#missionDetailFields"); fields.replaceChildren();
  if (event) for (const [key, value] of [["Hora", shownTime(event)], ["Sistema", event.platform], ["Origen", event.source], ["Cuenta", event.actor], ["Equipo", event.host], ["IP", event.ip], ["Ruta", event.path], ["Proceso", event.process], ["Interpretación", event.detail]]) { if (value) { add(fields, "dt", key); add(fields, "dd", value); } }
  const control = $("#missionDetailEvidence"); control.disabled = !event; control.checked = !!event && session.evidence.includes(event.id);
  renderFieldGuide(event);
}
function renderEvents() {
  const events = visibleEvents();
  $("#missionVisibleCount").textContent = `${events.length} eventos disponibles`;
  renderMetrics(events);
  if (!events.some(event => event.id === session.selectedId)) session.selectedId = events[0]?.id || null;
  const cards = $("#missionEventList"), nav = $("#missionEventNav"); cards.replaceChildren(); nav.replaceChildren();
  for (const event of events) {
    const card = add(cards, "div", "", "mission-event-card");
    const inspect = add(card, "button", `${shownTime(event)} · ${actionNames[event.action] || event.action} · ${objectOf(event)}`);
    inspect.type = "button"; add(inspect, "small", `${event.id} · ${event.actor} · ${event.source} · FICTICIO`);
    inspect.addEventListener("click", () => selectEvent(event.id));
    const label = add(card, "label", ""); const checkbox = document.createElement("input"); checkbox.type = "checkbox"; checkbox.checked = session.evidence.includes(event.id); checkbox.setAttribute("aria-label", `Citar ${event.id} como evidencia`); checkbox.addEventListener("change", () => toggleEvidence(event.id, checkbox.checked)); label.append(checkbox, document.createTextNode(" Citar"));
    const navButton = add(nav, "button", `${event.id} · ${actionNames[event.action] || event.action}${event.path ? ` · ${event.path}` : ""}`, event.id === session.selectedId ? "active" : "");
    navButton.type = "button"; add(navButton, "small", `${shownTime(event)} · ${event.source}`); navButton.addEventListener("click", () => { session.selectedId = event.id; renderEvents(); save(); });
  }
  if (!events.length) { add(cards, "p", "No hay eventos para estos filtros.", "muted"); add(nav, "p", "Cambia los filtros o consulta otra fuente.", "muted"); }
  renderDetail(events); renderEvidenceSummary();
}
function showFeedback() {
  const root = $("#missionFeedback"); root.replaceChildren();
  if (!session.review) { root.hidden = true; $("#downloadReport").disabled = true; return; }
  add(root, "h3", "Revisión de tu decisión");
  if (session.review.skills) {
    add(root, "p", session.review.completed ? "Recorrido completado · comprobaciones y pruebas correctas" : "Puedes corregir tus respuestas y volver a revisar.");
    for (const skill of session.review.skills) add(root, "p", `${skill.passed ? "✓" : "○"} ${skill.label}`, skill.passed ? "good" : "improve");
  }
  for (const item of session.review.feedback) add(root, "p", item.text, item.kind);
  add(root, "p", session.review.note, "muted"); root.hidden = false; $("#downloadReport").disabled = false;
}
function renderSession() {
  clearAiReview();
  $("#missionWorkspace").hidden = false;
  $("#activeMissionTitle").textContent = session.data.mission.title;
  $("#missionContext").textContent = session.data.mission.context;
  $("#missionTask").textContent = session.data.mission.task;
  $("#missionHypothesis").value = session.hypothesis || "";
  $("#missionUnknowns").value = session.unknowns || "";
  $("#missionRationale").value = session.rationale || "";
  for (const input of document.querySelectorAll('input[name="missionDecision"]')) input.checked = input.value === session.decision;
  $("#hintText").textContent = session.hintsShown ? session.data.mission.hints[session.hintsShown - 1] : "Puedes pedir dos pistas sin revelar la solución.";
  $("#showHint").disabled = session.hintsShown >= session.data.mission.hints.length;
  renderStages(); renderProgress(); renderEvents(); showFeedback(); setView(session.view || "panorama"); save();
}
async function requestJson(url, payload) {
  const response = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
  const data = await response.json(); if (!response.ok) throw new Error(data.error || "No se pudo completar la solicitud."); return data;
}
async function startMission() {
  try { if (localStorage.getItem(savedKey($("#missionSelect").value)) && !window.confirm("Ya hay un progreso guardado para este caso. Empezar de nuevo lo sustituirá. ¿Continuar?")) return; } catch { /* La misión puede iniciarse sin almacenamiento. */ }
  const button = $("#startMission"); button.disabled = true;
  try {
    const data = await requestJson("/api/missions/start", { mission_id: $("#missionSelect").value });
    session = { data, unlocked: 1, evidence: [], selectedId: null, hypothesis: "", unknowns: "", rationale: "", decision: "", hintsShown: 0, view: "panorama", review: null };
    $("#missionCategory").value = "all"; $("#missionSearch").value = "";
    renderSession(); setStatus("Misión iniciada. Analiza la alerta y consulta las fuentes cuando las necesites.");
    $("#missionWorkspace").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) { setStatus(error.message || "No se pudo iniciar la misión.", true); }
  finally { button.disabled = false; }
}
function resumeMission() {
  try {
    const saved = JSON.parse(localStorage.getItem(savedKey($("#missionSelect").value)) || "null");
    if (!saved?.data?.mission || !Array.isArray(saved.data.events) || !Array.isArray(saved.data.stages) || !Number.isInteger(saved.unlocked)) throw new Error("No hay un progreso válido.");
    session = saved; renderSession(); setStatus("Progreso recuperado. Continúa la investigación donde la dejaste.");
    $("#missionWorkspace").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (error) { setStatus(error.message || "No se pudo recuperar el progreso.", true); }
}
function deleteMissionProgress() {
  const id = $("#missionSelect").value;
  if (!window.confirm("¿Borrar el progreso guardado de este caso en este navegador?")) return;
  try { localStorage.removeItem(savedKey(id)); } catch { setStatus("No se pudo borrar el progreso del navegador.", true); return; }
  if (session?.data?.mission?.id === id) { session = null; $("#missionWorkspace").hidden = true; }
  updateSavedControls(); setStatus("Progreso borrado. Puedes empezar este caso de nuevo.");
}
async function reviewDecision() {
  if (!session) return;
  const button = $("#reviewMission"); button.disabled = true;
  try {
    session.review = await requestJson("/api/missions/review", { mission_id: session.data.mission.id, decision: session.decision, evidence_ids: session.evidence, rationale: session.rationale, hypothesis: session.hypothesis, unknowns: session.unknowns, answers: session.answers || {}, document_ids: session.documents || [] });
    showFeedback(); save(); setStatus("Decisión revisada. Lee las observaciones y contrástalas con los registros.");
    $("#missionFeedback").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (error) { setStatus(error.message || "No se pudo revisar la decisión.", true); }
  finally { button.disabled = false; }
}
async function loadAiStatus() {
  try {
    const response = await fetch("/api/ai/status");
    if (!response.ok) throw new Error();
    const status = await response.json();
    aiConfigured = !!status.configured;
    $("#missionAiStatus").textContent = aiConfigured ? `IA disponible · ${status.provider} · ${status.model}` : "IA pendiente de configuración en el servidor. La revisión por reglas funciona sin clave.";
  } catch { aiConfigured = false; $("#missionAiStatus").textContent = "No se pudo comprobar la configuración de IA."; }
  updateAiButton();
}
async function reviewWithAi() {
  if (!session || !aiConfigured || !$("#missionAiConsent").checked) return;
  if (!session.evidence.length) { setStatus("Marca al menos un evento como evidencia antes de pedir la revisión con IA.", true); return; }
  if (!session.decision) { setStatus("Elige primero qué harías con el caso.", true); return; }
  const version = ++aiRequestVersion;
  const button = $("#reviewMissionAi"); button.disabled = true;
  const feedback = $("#missionAiFeedback"); feedback.hidden = false; feedback.replaceChildren(); add(feedback, "p", "Consultando el tutor de IA…", "muted");
  try {
    const result = await requestJson("/api/missions/ai-review", {
      mission_id: session.data.mission.id, decision: session.decision,
      evidence_ids: session.evidence, hypothesis: session.hypothesis,
      unknowns: session.unknowns, rationale: session.rationale,
      answers: session.answers || {}, document_ids: session.documents || [],
      events: session.evidence.map(id => {
        const event = session.data.events.find(item => item.id === id);
        return event ? Object.fromEntries(aiEventFields.map(field => [field, event[field] ?? ""])) : { id };
      }),
      anonymize: $("#missionAiAnonymize").checked, consent: true,
    });
    if (version !== aiRequestVersion) return;
    feedback.replaceChildren(); add(feedback, "h3", "Revisión del tutor IA");
    if (result.incomplete) add(feedback, "p", "La revisión llegó incompleta. Vuelve a consultarla antes de usarla como conclusión.", "caution");
    add(feedback, "p", result.answer, "mission-ai-answer");
    if (result.unknown_references?.length) add(feedback, "p", `Atención: la IA mencionó ID no incluidos entre tus evidencias: ${result.unknown_references.join(", ")}.`, "caution");
    add(feedback, "p", `Modelo: ${result.model}. Contrasta cada afirmación con los registros originales.`, "muted");
    feedback.scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (error) { if (version === aiRequestVersion) { feedback.replaceChildren(); add(feedback, "p", error.message || "No se pudo obtener la revisión de IA.", "error"); } }
  finally { if (version === aiRequestVersion) { $("#missionAiConsent").checked = false; updateAiButton(); } }
}
function downloadReport() {
  if (!session?.review) return;
  const mission = session.data.mission;
  const decisionNames = { close: "Cerrar", investigate: "Seguir investigando", escalate: "Escalar" };
  const cited = session.data.events.filter(event => session.evidence.includes(event.id));
  const lines = [`# Informe SOC · ${mission.title}`, "", "**CASO FICTICIO · PRÁCTICA**", "", `Fecha de exportación: ${new Date().toLocaleString("es-ES")}`, "", "## Alerta y objetivo", mission.context, "", mission.task, "", "## Hipótesis", session.hypothesis || "Sin anotar", "", "## Decisión", decisionNames[session.decision] || "Sin decidir", "", "## Justificación", session.rationale || "Sin justificar", "", "## Qué falta confirmar", session.unknowns || "Sin anotar", "", "## Evidencias citadas"];
  for (const event of cited) lines.push("", `### ${event.id} · ${actionNames[event.action] || event.action}`, `${shownTime(event)} · ${event.platform} · ${event.source} · ${event.actor}`, "", "```text", event.raw || "", "```");
  if (!cited.length) lines.push("", "No se citaron eventos.");
  for (const doc of session.data.learning?.documents || []) if ((session.documents || []).includes(doc.id)) lines.push("", `### ${doc.id} · ${doc.title}`, doc.text);
  if (session.review.skills) lines.push("", "## Comprobaciones de aprendizaje", ...session.review.skills.map(skill => `- ${skill.passed ? "Correcto" : "Por revisar"}: ${skill.label}`));
  lines.push("", "## Revisión guiada", ...session.review.feedback.map(item => `- ${item.text}`), "", session.review.note, "");
  const url = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" }));
  const link = document.createElement("a"); link.href = url; link.download = `informe-soc-${mission.id}.md`; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
async function loadCatalog() {
  try { const response = await fetch("/api/missions"); const data = await response.json(); if (!response.ok) throw new Error(); catalog = data.missions || []; const select = $("#missionSelect"); select.replaceChildren(); for (const mission of catalog) { const option = document.createElement("option"); option.value = mission.id; option.textContent = `${mission.title} · ${mission.duration}`; select.append(option); } updateSummary(); }
  catch { $("#missionSummary").textContent = "No se pudo cargar el catálogo. Comprueba que el servidor está iniciado."; }
  try {
    const legacy = JSON.parse(localStorage.getItem(LEGACY_KEY) || "null");
    if (legacy?.data?.mission?.id && !localStorage.getItem(savedKey(legacy.data.mission.id))) localStorage.setItem(savedKey(legacy.data.mission.id), JSON.stringify(legacy));
    if (legacy) localStorage.removeItem(LEGACY_KEY);
  } catch { /* Se mantiene el resto de misiones aunque un guardado antiguo esté dañado. */ }
  updateSavedControls();
}
function updateSummary() { const mission = catalog.find(item => item.id === $("#missionSelect").value); $("#missionSummary").textContent = mission?.summary || ""; updateSavedControls(); }

$("#missionSelect").addEventListener("change", updateSummary);
$("#startMission").addEventListener("click", startMission);
$("#resumeMission").addEventListener("click", resumeMission);
$("#deleteMissionProgress").addEventListener("click", deleteMissionProgress);
$("#missionPanoramaButton").addEventListener("click", () => setView("panorama"));
$("#missionInvestigationButton").addEventListener("click", () => setView("investigation"));
$("#missionCategory").addEventListener("change", () => { if (session) renderEvents(); });
$("#missionSearch").addEventListener("input", () => { if (session) renderEvents(); });
$("#missionDetailEvidence").addEventListener("change", event => { if (session?.selectedId) toggleEvidence(session.selectedId, event.target.checked); });
$("#showHint").addEventListener("click", () => { if (!session || session.hintsShown >= session.data.mission.hints.length) return; session.hintsShown++; $("#hintText").textContent = session.data.mission.hints[session.hintsShown - 1]; $("#showHint").disabled = session.hintsShown >= session.data.mission.hints.length; save(); });
for (const [selector, key] of [["#missionHypothesis", "hypothesis"], ["#missionUnknowns", "unknowns"], ["#missionRationale", "rationale"]]) $(selector).addEventListener("input", event => { if (!session) return; session[key] = event.target.value; invalidateReview(); save(); });
for (const input of document.querySelectorAll('input[name="missionDecision"]')) input.addEventListener("change", () => { if (!session) return; session.decision = input.value; invalidateReview(); save(); });
$("#reviewMission").addEventListener("click", reviewDecision);
$("#selectAllEvidence").addEventListener("click", selectAvailableEvidence);
$("#clearEvidence").addEventListener("click", clearEvidence);
$("#missionAiConsent").addEventListener("change", updateAiButton);
$("#missionAiAnonymize").addEventListener("change", clearAiReview);
$("#reviewMissionAi").addEventListener("click", reviewWithAi);
$("#downloadReport").addEventListener("click", downloadReport);
loadCatalog();
loadAiStatus();
