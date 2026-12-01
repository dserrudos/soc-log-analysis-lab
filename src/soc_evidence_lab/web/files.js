const state = { events: [], filtered: [], sources: [], aiSelected: new Set(), selectedId: null, view: "panorama", scenarios: [], activeScenario: null };
const $ = (selector) => document.querySelector(selector);
const labels = { auth_failure: "Acceso fallido", auth_success: "Acceso correcto", created: "Creado", modified: "Modificado", deleted: "Eliminado", renamed: "Renombrado", created_or_overwritten: "Creado o sobrescrito", write_access: "Derecho de escritura", delete_access: "Derecho DELETE", deleted_unknown_path: "Borrado sin ruta" };
const evidenceNotes = { write_access: "Se usó un derecho de escritura; el registro no prueba que cambiara el contenido.", delete_access: "Se usó DELETE; sin otro evento no se confirma el borrado.", deleted_unknown_path: "Se confirma un borrado, pero este registro no identifica la ruta.", created_or_overwritten: "Sysmon indica creación o sobrescritura; este evento no distingue las dos.", auth_success: "La cuenta logró autenticarse; el evento no demuestra quién la utilizó.", auth_failure: "Se rechazó una autenticación. Por sí sola no demuestra un ataque." };

function timeOf(stamp) {
  const date = new Date(Number(stamp) * 1000);
  if (Number.isNaN(date.getTime())) return "Hora no válida";
  return $("#timeZone").value === "utc" ? `${date.toLocaleString("es-ES", { timeZone: "UTC" })} UTC` : date.toLocaleString("es-ES");
}
function objectOf(event) { return event.previous_path ? `${event.previous_path} → ${event.path}` : (event.path || event.ip || event.detail); }
function addText(parent, tag, value, className = "") { const node = document.createElement(tag); node.textContent = value ?? ""; if (className) node.className = className; parent.append(node); return node; }
function reportText(value) { return String(value ?? "").replace(/[\r\n\t]+/g, " ").replace(/[\\`*_\[\]<>|]/g, "\\$&").slice(0, 300); }
function downloadCaseReport() {
  if (!state.events.length) return;
  const events = [...state.events].sort((a, b) => Number(a.timestamp) - Number(b.timestamp));
  const counts = new Map();
  for (const event of events) counts.set(event.action, (counts.get(event.action) || 0) + 1);
  const lines = ["# Borrador de análisis SOC", "", `Generado: ${new Date().toLocaleString("es-ES")}`, `Horas de la cronología: ${$("#timeZone").value === "utc" ? "UTC" : "zona local del navegador"}`, "", "**Resumen automático por reglas; no es una conclusión de incidente.**", "", "## Fuentes importadas"];
  for (const source of state.sources) lines.push(`- ${reportText(source.name)} · ${source.count} eventos · ${reportText(source.format)}${source.synthetic ? " · FICTICIO" : ""}`);
  lines.push("", "## Hechos observados", `- ${events.length} eventos normalizados entre ${timeOf(events[0].timestamp)} y ${timeOf(events.at(-1).timestamp)}.`, ...[...counts].map(([action, count]) => `- ${count} × ${reportText(labels[action] || action)}.`));
  lines.push("", "## Cronología e identificadores", "Cada línea procede de un evento importado; abre su ID en la aplicación para contrastarlo con la fuente original.", "");
  for (const event of events.slice(0, 100)) lines.push(`- ${timeOf(event.timestamp)} · ${reportText(event.id)} · ${reportText(event.platform)} · ${reportText(labels[event.action] || event.action)} · ${reportText(event.actor || "Cuenta no indicada")} · ${reportText(event.path || event.ip || event.detail || "Sin objeto")} · ${reportText(event.sourceName || event.source)}`);
  if (events.length > 100) lines.push(`- Se muestran los 100 primeros de ${events.length} eventos; consulta el resto en la aplicación.`);
  lines.push("", "## Límites y comprobaciones pendientes", "- Una cuenta o IP registrada no identifica por sí sola a una persona ni demuestra intención.", "- Un derecho de escritura o DELETE no prueba por sí solo una modificación o eliminación; contrasta los eventos relacionados.", "- Verifica zonas horarias, cobertura de auditoría y registros omitidos antes de atribuir una secuencia.", "- Redacta una hipótesis, cita los IDs que la sostienen y anota qué dato adicional necesitas.", "", "Este archivo se generó localmente y puede contener cuentas, rutas o IP de los registros importados. Revísalo antes de compartirlo.", "");
  const url = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" }));
  const link = document.createElement("a"); link.href = url; link.download = "borrador-soc-evidence-lab.md"; document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function setView(view) {
  state.view = view;
  $("#panoramaView").hidden = view !== "panorama";
  $("#investigationView").hidden = view !== "investigacion";
  for (const [id, active] of [["#panoramaButton", view === "panorama"], ["#investigationButton", view === "investigacion"]]) { $(id).classList.toggle("active", active); $(id).setAttribute("aria-pressed", String(active)); }
  if (view === "investigacion") renderDetail();
}
function selectEvent(id) { state.selectedId = id; setView("investigacion"); renderTimeline(); renderDetail(); }
function renderSources() {
  const chips = $("#sourceChips"); chips.replaceChildren();
  for (const source of state.sources) addText(chips, "span", `${source.synthetic ? "FICTICIO · " : ""}${source.name} · ${source.count} eventos`, `source-chip${source.synthetic ? " synthetic-chip" : ""}`);
  if (!state.sources.length) addText(chips, "span", "Aún no hay fuentes importadas", "muted");
  $("#caseTitle").textContent = state.sources.length ? `Caso · ${state.sources.length} fuente${state.sources.length === 1 ? "" : "s"}` : "Panorama del caso";
  $("#downloadCaseReport").disabled = state.events.length === 0;
}
function renderMetrics() {
  const metrics = $("#metrics"); metrics.replaceChildren();
  const definitions = [["Eventos visibles", state.filtered.length], ["Accesos fallidos", state.filtered.filter(e => e.action === "auth_failure").length], ["Accesos correctos", state.filtered.filter(e => e.action === "auth_success").length], ["Actividad de archivos", state.filtered.filter(e => e.category === "file").length]];
  for (const [title, value] of definitions) { const card = addText(metrics, "div", "", "metric"); addText(card, "span", title); addText(card, "strong", String(value)); }
}
function renderChart() {
  const chart = $("#activityChart"); chart.replaceChildren();
  if (!state.filtered.length) { chart.textContent = "No hay eventos para representar."; return; }
  const stamps = state.filtered.map(e => Number(e.timestamp)); const low = Math.min(...stamps); const high = Math.max(...stamps); const bins = Array.from({ length: 12 }, () => ({ auth: 0, file: 0 }));
  for (const event of state.filtered) { const index = high === low ? 0 : Math.min(11, Math.floor((Number(event.timestamp) - low) / (high - low) * 12)); bins[index][event.category === "auth" ? "auth" : "file"]++; }
  const peak = Math.max(1, ...bins.map(bin => bin.auth + bin.file));
  for (const [index, bin] of bins.entries()) {
    const column = addText(chart, "div", "", "chart-column"); const stack = addText(column, "div", "", "chart-stack");
    const auth = addText(stack, "span", "", "chart-auth"); auth.style.height = `${bin.auth / peak * 100}%`;
    const file = addText(stack, "span", "", "chart-file"); file.style.height = `${bin.file / peak * 100}%`;
    column.title = `${bin.auth} autenticaciones; ${bin.file} eventos de archivo`;
    addText(column, "small", index === 0 ? timeOf(low) : index === 11 ? timeOf(high) : "·");
  }
}
function renderRows() {
  const rows = $("#overviewRows"); rows.replaceChildren();
  for (const event of state.filtered) {
    const row = document.createElement("tr"); row.tabIndex = 0;
    const selection = addText(row, "td", "", "select-cell");
    const checkbox = document.createElement("input"); checkbox.type = "checkbox"; checkbox.checked = state.aiSelected.has(event.id); checkbox.setAttribute("aria-label", `Seleccionar ${event.id} para el tutor IA`);
    checkbox.addEventListener("click", click => click.stopPropagation());
    checkbox.addEventListener("change", () => { if (checkbox.checked) { if (state.aiSelected.size >= 20) { checkbox.checked = false; setAIStatus("Puedes seleccionar hasta 20 eventos por análisis.", true); return; } state.aiSelected.add(event.id); } else state.aiSelected.delete(event.id); $("#aiConsent").checked = false; updateAISelection(); });
    selection.append(checkbox);
    for (const value of [timeOf(event.timestamp), event.platform, labels[event.action] || event.action, `${event.actor}${event.ip ? ` · ${event.ip}` : ""}`, objectOf(event), `${event.synthetic ? "FICTICIO · " : ""}${event.source} · ${event.id}`]) addText(row, "td", value);
    row.addEventListener("click", () => selectEvent(event.id)); row.addEventListener("keydown", key => { if (key.key === "Enter" || key.key === " ") { key.preventDefault(); selectEvent(event.id); } }); rows.append(row);
  }
  if (!state.filtered.length) { const row = addText(rows, "tr", ""); const cell = addText(row, "td", "No hay eventos para los filtros elegidos."); cell.colSpan = 7; }
  updateAISelection();
}
function updateAISelection() { $("#selectedCount").textContent = `${state.aiSelected.size} evento${state.aiSelected.size === 1 ? "" : "s"} seleccionado${state.aiSelected.size === 1 ? "" : "s"} (máximo 20)`; $("#analyzeButton").disabled = state.aiSelected.size === 0; }
function setAIStatus(message, error = false) { $("#aiStatus").textContent = message; $("#aiStatus").classList.toggle("error", error); }
async function loadAIStatus() {
  try { const response = await fetch("/api/ai/status"); const info = await response.json(); $("#aiConfigStatus").textContent = info.configured ? `Conectado: ${info.provider} · modelo ${info.model}` : "Sin configurar todavía. Añade la clave y el modelo al entorno del servidor."; }
  catch { $("#aiConfigStatus").textContent = "No se pudo consultar la configuración del proveedor."; }
}
async function analyzeSelected() {
  if (!state.aiSelected.size) { setAIStatus("Selecciona uno o más eventos en la primera columna de la tabla.", true); return; }
  if (!$("#aiConsent").checked) { setAIStatus("Confirma que aceptas enviar estos eventos al proveedor antes de continuar.", true); return; }
  const events = state.events.filter(event => state.aiSelected.has(event.id)).map(({ raw, ...event }) => event);
  const anonymize = $("#anonymizeToggle").checked;
  const button = $("#analyzeButton"); button.disabled = true; button.textContent = "Analizando…"; setAIStatus(`Enviando ${events.length} eventos ${anonymize ? "con anonimización" : "sin anonimizar"}…`); $("#aiAnswer").hidden = true;
  try {
    const response = await fetch("/api/ai/analyze", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ events, anonymize }) });
    const result = await response.json(); if (!response.ok) throw new Error(result.error || "No se pudo analizar el caso.");
    const answer = $("#aiAnswer"); answer.replaceChildren();
    if (result.incomplete) addText(answer, "p", "La explicación llegó incompleta. Contrasta lo recibido con los registros y vuelve a intentarlo si necesitas el cierre.", "citation-warning");
    if (result.unknown_references?.length) addText(answer, "p", `Aviso: la respuesta cita identificadores que no seleccionaste: ${result.unknown_references.join(", ")}. Verifica o descarta esas referencias.`, "citation-warning");
    addText(answer, "p", result.answer, "assistant-answer");
    addText(answer, "small", `Modelo: ${result.model} · Eventos enviados: ${result.event_ids.join(", ")}`, "muted"); answer.hidden = false;
    setAIStatus("Análisis recibido. Comprueba cada afirmación en la evidencia original.");
  } catch (error) { setAIStatus(error.message || "Error al consultar al proveedor.", true); }
  finally { button.disabled = state.aiSelected.size === 0; button.textContent = "Analizar eventos seleccionados"; }
}
function renderFacts() {
  const facts = $("#facts"); facts.replaceChildren();
  const groups = [["auth_failure", "intento rechazado", "intentos rechazados"], ["auth_success", "acceso aceptado", "accesos aceptados"], ["deleted", "borrado registrado", "borrados registrados"], ["created", "creación confirmada", "creaciones confirmadas"], ["modified", "modificación confirmada", "modificaciones confirmadas"], ["write_access", "uso de derecho de escritura", "usos de derecho de escritura"], ["delete_access", "uso de derecho DELETE sin confirmar borrado", "usos de derecho DELETE sin confirmar borrado"]];
  for (const [action, singular, plural] of groups) { const matching = state.filtered.filter(e => e.action === action); if (!matching.length) continue; const button = addText(facts, "button", `${matching.length} ${matching.length === 1 ? singular : plural}`, "fact"); button.type = "button"; addText(button, "small", `Ver fuente: ${matching[0].source} · ${matching[0].id}`); button.addEventListener("click", () => selectEvent(matching[0].id)); }
  if (!facts.childElementCount) facts.textContent = state.filtered.length ? "Hay eventos visibles; selecciona uno para ver su evidencia." : "Carga un registro o cambia los filtros.";
}
function renderTimeline() {
  const timeline = $("#fileTimeline"); timeline.replaceChildren();
  for (const event of state.filtered) { const button = addText(timeline, "button", `${timeOf(event.timestamp)} · ${labels[event.action] || event.action} · ${objectOf(event)}`, `file-event${event.id === state.selectedId ? " active" : ""}`); button.type = "button"; addText(button, "small", `${event.synthetic ? "FICTICIO · " : ""}${event.platform} / ${event.source} · ${event.id} · ${event.actor}`); button.addEventListener("click", () => selectEvent(event.id)); }
  if (!state.filtered.length) timeline.textContent = "No hay eventos para estos filtros.";
}
function renderDetail() {
  const event = state.filtered.find(item => item.id === state.selectedId);
  $("#detailSourceLabel").textContent = event?.synthetic ? "EVIDENCIA ORIGINAL · FICTICIA" : "EVIDENCIA ORIGINAL";
  $("#detailTitle").textContent = event ? `${labels[event.action] || event.action} · ${event.id}` : "Selecciona un evento";
  $("#detailInterpretation").textContent = event ? (evidenceNotes[event.action] || event.detail) : "";
  $("#rawLog").textContent = event?.raw || "Aquí aparecerá el registro original.";
  const fields = $("#detailFields"); fields.replaceChildren(); if (!event) return;
  for (const [title, value] of [["Hora mostrada", timeOf(event.timestamp)], ["Hora UTC", event.utc], ["Sistema", event.platform], ["Origen", event.source], ["Equipo", event.host], ["Cuenta registrada", event.actor], ["IP", event.ip], ["Ruta", event.path], ["Ruta anterior", event.previous_path], ["Proceso", event.process], ["Interpretación", event.detail]]) { if (!value) continue; addText(fields, "dt", title); addText(fields, "dd", value); }
}
function applyFilters() {
  const platform = $("#platformFilter").value, category = $("#categoryFilter").value, action = $("#actionFilter").value, search = $("#searchFilter").value.trim().toLocaleLowerCase("es-ES");
  state.filtered = state.events.filter(event => (platform === "all" || event.platform === platform) && (category === "all" || event.category === category) && (action === "all" || event.action === action) && [event.path, event.previous_path, event.actor, event.process, event.id, event.ip, event.host, event.source].some(value => String(value || "").toLocaleLowerCase("es-ES").includes(search)));
  if (!state.filtered.some(event => event.id === state.selectedId)) state.selectedId = state.filtered[0]?.id || null;
  $("#filterCount").textContent = `${state.filtered.length} de ${state.events.length} eventos`;
  renderMetrics(); renderChart(); renderRows(); renderFacts(); renderTimeline(); renderDetail();
}
function renderImportDetails(data, filename) {
  $("#importSummary").textContent = `${filename} · ${data.skipped.length} registros omitidos`;
  const warnings = $("#warnings"); warnings.replaceChildren(); for (const warning of data.warnings || []) addText(warnings, "p", warning);
  const list = $("#skippedList"); list.replaceChildren(); for (const item of data.skipped.slice(0, 50)) { const details = addText(list, "details", "", "skipped-item"); addText(details, "summary", `${item.id} · ${item.reason}`); addText(details, "pre", item.raw); }
  if (data.skipped.length > 50) addText(list, "p", `Mostrando 50 de ${data.skipped.length} omisiones.`);
  if (!data.skipped.length) addText(list, "p", "No hubo registros omitidos.");
}
function setStatus(message, error = false) { $("#importStatus").textContent = message; $("#importStatus").classList.toggle("error", error); }
function appendEvents(data, name, format, synthetic = false) {
  const prefix = `F${state.sources.length + 1}-`;
  for (const event of data.events) { event.id = prefix + event.id; event.sourceName = name; if (synthetic) { event.synthetic = true; event.scenarioTitle = name; } }
  state.sources.push({ name, count: data.events.length, format, synthetic });
  state.events.push(...data.events); state.events.sort((a, b) => Number(a.timestamp) - Number(b.timestamp));
  state.selectedId = data.events[0]?.id || state.selectedId; renderSources(); renderImportDetails(data, name); applyFilters();
}
async function importContent(format, content, name, synthetic = false) {
  setStatus(`Analizando ${name}…`);
  try {
    const payload = { format, ...(format === "windows-evtx" ? { content_base64: content } : { content }) };
    if (format === "linux-auth") { payload.year = Number($("#authYear").value); payload.timezone = $("#authZone").value.trim(); }
    const response = await fetch("/api/import", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
    const data = await response.json(); if (!response.ok) throw new Error(data.error || "No se pudo importar.");
    appendEvents(data, name, format, synthetic);
    setStatus(`${name}: ${data.events.length} eventos incorporados; ${data.skipped.length} omitidos. ${state.events.length} eventos en el caso.`);
  } catch (error) { setStatus(error.message || "Error al importar.", true); }
}
async function fileToBase64(file) { const bytes = new Uint8Array(await file.arrayBuffer()); let binary = ""; for (let start = 0; start < bytes.length; start += 16384) binary += String.fromCharCode(...bytes.subarray(start, start + 16384)); return btoa(binary); }
function detectFormat(filename, text = "") {
  const extension = filename.toLocaleLowerCase("es-ES").split(".").pop();
  if (extension === "evtx") return "windows-evtx";
  if (extension === "xml") return "windows-xml";
  const lines = text.split(/\r?\n/).slice(0, 50);
  if (extension === "jsonl" && lines.some(line => /"source"\s*:\s*"inotify"/.test(line))) return "linux-inotify";
  if (lines.some(line => /^type=(?:SYSCALL|PATH)\s+msg=audit\(/.test(line))) return "linux-auditd";
  if (lines.some(line => /^(?:[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+\S+\s+sshd(?:\[\d+\])?:\s+(?:(?:Failed|Accepted)\s+(?:password|publickey|keyboard-interactive)\b|Invalid user\b)/i.test(line))) return "linux-auth";
  return "";
}
$("#formatSelect").addEventListener("change", () => { $("#authSettings").hidden = $("#formatSelect").value !== "linux-auth"; $("#logFile").value = ""; });
  $("#logFile").addEventListener("change", async change => {
    const file = change.target.files[0]; if (!file) return;
    const isEvtx = file.name.toLocaleLowerCase("es-ES").endsWith(".evtx");
    const limit = isEvtx ? 5_000_000 : 750_000;
    if (file.size > limit) { setStatus(`Máximo ${limit / 1_000_000} MB para este formato.`, true); change.target.value = ""; return; }
    const content = isEvtx ? null : await file.text();
    const detected = detectFormat(file.name, content || "");
    const format = detected || $("#formatSelect").value;
  if (detected) { $("#formatSelect").value = detected; $("#authSettings").hidden = detected !== "linux-auth"; }
  setStatus(detected ? `Formato detectado: ${format}. Analizando ${file.name}…` : `Usando el formato seleccionado: ${format}.`);
  await importContent(format, format === "windows-evtx" ? await fileToBase64(file) : content, file.name);
  change.target.value = "";
});
$("#loadSample").addEventListener("click", async () => { const format = $("#formatSelect").value; const examples = { "linux-auditd": "sample-file-audit.log", "linux-auth": "sample-auth.log", "windows-xml": "sample-windows.xml" }; if (!examples[format]) { setStatus("Para este formato, selecciona un archivo real exportado.", true); return; } try { const name = examples[format], response = await fetch(name); if (!response.ok) throw new Error("No se pudo cargar el ejemplo."); await importContent(format, await response.text(), `${name} · ficticio`, true); } catch (error) { setStatus(error.message, true); } });
$("#resetCase").addEventListener("click", () => { state.events = []; state.sources = []; state.aiSelected.clear(); state.selectedId = null; state.activeScenario = null; $("#scenarioChallenge").hidden = true; $("#aiConsent").checked = false; renderSources(); applyFilters(); $("#importDetails").open = false; setStatus("Caso vacío. Añade una fuente para empezar."); setAIStatus("No se ha enviado ningún evento."); });
$("#downloadCaseReport").addEventListener("click", downloadCaseReport);
$("#aiConsent").addEventListener("change", () => { if ($( "#aiConsent").checked) setAIStatus("Consentimiento registrado para el análisis que inicies ahora."); });
$("#analyzeButton").addEventListener("click", analyzeSelected);
$("#panoramaButton").addEventListener("click", () => setView("panorama")); $("#investigationButton").addEventListener("click", () => setView("investigacion"));
for (const selector of ["#platformFilter", "#categoryFilter", "#actionFilter", "#timeZone"]) $(selector).addEventListener("change", applyFilters);
$("#searchFilter").addEventListener("input", applyFilters);
async function loadScenarios() {
  try {
    const response = await fetch("/api/scenarios"); const data = await response.json(); if (!response.ok) throw new Error();
    state.scenarios = data.scenarios || []; const select = $("#scenarioSelect"); select.replaceChildren();
    for (const scenario of state.scenarios) { const option = document.createElement("option"); option.value = scenario.id; option.textContent = `${scenario.system} · ${scenario.title}`; select.append(option); }
    updateScenarioGoal();
  } catch { $("#scenarioSelect").replaceChildren(new Option("No se pudieron cargar", "")); $("#scenarioGoal").textContent = "Comprueba que la aplicación está actualizada."; }
}
function updateScenarioGoal() { const scenario = state.scenarios.find(item => item.id === $("#scenarioSelect").value); $("#scenarioGoal").textContent = scenario ? `${scenario.level} · ${scenario.goal}` : ""; }
async function generateScenario() {
  const button = $("#generateScenario"); button.disabled = true; button.textContent = "Generando…";
  try {
    if (state.sources.some(source => !source.synthetic) && !window.confirm("El caso actual contiene registros importados. El escenario ficticio se añadirá a esos eventos. ¿Quieres continuar?")) return;
    const response = await fetch("/api/scenarios/generate", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ scenario_id: $("#scenarioSelect").value }) });
    const data = await response.json(); if (!response.ok) throw new Error(data.error || "No se pudo generar el escenario.");
    const { scenario } = data;
    if (state.sources.length && state.sources.every(source => source.synthetic)) { state.events = []; state.sources = []; state.aiSelected.clear(); state.selectedId = null; }
    appendEvents(data, scenario.title, scenario.format, true);
    $("#scenarioSystem").textContent = `FICTICIO · ${scenario.system}`; $("#scenarioLevel").textContent = ` · ${scenario.level}`;
    $("#scenarioQuestion").textContent = scenario.question; $("#scenarioStatus").textContent = `${data.events.length} eventos sintéticos cargados. Responde con los hechos y sus límites antes de abrir la explicación.`;
    $("#scenarioAnswer").textContent = scenario.answer; $("#scenarioAnswer").hidden = true; $("#revealScenarioAnswer").textContent = "Ver explicación";
    $("#scenarioChallenge").hidden = false; $("#importDetails").open = false; setStatus(`Caso ficticio generado en local: ${data.events.length} eventos. No se llamó a ningún proveedor de IA.`);
    $("#scenarioChallenge").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (error) { setStatus(error.message || "Error al generar el escenario.", true); }
  finally { button.disabled = false; button.textContent = "Generar otro caso"; }
}
$("#scenarioSelect").addEventListener("change", updateScenarioGoal);
$("#generateScenario").addEventListener("click", generateScenario);
$("#revealScenarioAnswer").addEventListener("click", () => { const answer = $("#scenarioAnswer"); answer.hidden = !answer.hidden; $("#revealScenarioAnswer").textContent = answer.hidden ? "Ver explicación" : "Ocultar explicación"; });
renderSources(); applyFilters(); loadAIStatus(); $("#loadSample").click();
loadScenarios();
