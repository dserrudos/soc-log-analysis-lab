/* Enseñanza local: las soluciones y la evaluación llegan del servidor al revisar. */
function renderLearning() {
  let root = document.querySelector("#learningPanel");
  if (!root) {
    root = document.createElement("section"); root.id = "learningPanel"; root.className = "panel learning-panel";
    document.querySelector(".mission-decision").before(root);
  }
  root.replaceChildren();
  const learning = session?.data?.learning;
  root.hidden = !learning;
  if (!learning) return;
  session.answers ||= {}; session.documents ||= [];
  add(root, "h2", "Aprende a sostener tu decisión");
  add(root, "p", "El tutor IA es opcional. Si lo utilizas, también recibirá un resumen del contexto de DOC-01 y DOC-02 cuando los hayas citado. La anonimización cubre los campos de los eventos; revisa los datos que escribes en tus notas.", "muted");
  add(root, "p", "Este recorrido tiene todas las pruebas necesarias para aplicar su criterio de decisión. Lee, responde y cita; después podrás comparar tu razonamiento con la resolución.");
  add(root, "h3", "Ficha de la captura"); add(root, "p", learning.coverage);
  add(root, "h3", "Criterio de decisión del ejercicio"); add(root, "p", learning.policy);
  const guideLabel = add(root, "label", "", "learning-option");
  const guide = document.createElement("input"); guide.type = "checkbox"; guide.checked = session.fieldHelp !== false;
  guide.addEventListener("change", () => { session.fieldHelp = guide.checked; renderEvents(); save(); });
  guideLabel.append(guide, document.createTextNode(" Mostrar ayuda de campos en Investigación (desactívala para practicar sin apoyo)"));
  add(root, "p", "En Investigación, el registro original resalta los nombres de campo explicados en la tabla. Todas las horas de estos recorridos se muestran en UTC.", "muted");
  if (session.unlocked >= 3) {
    add(root, "h3", "Pruebas de contexto recibidas · ficticias");
    for (const doc of learning.documents) {
      const card = add(root, "article", "", "learning-document");
      add(card, "h4", `${doc.id} · ${doc.title}`); add(card, "p", doc.text);
      const label = add(card, "label", "", "learning-option");
      const input = document.createElement("input"); input.type = "checkbox"; input.checked = session.documents.includes(doc.id);
      input.addEventListener("change", () => { session.documents = input.checked ? [...new Set([...session.documents, doc.id])] : session.documents.filter(id => id !== doc.id); invalidateReview(); save(); });
      label.append(input, document.createTextNode(` Citar ${doc.id} en mi decisión`));
    }
  } else add(root, "p", "Los documentos de contexto llegarán al consultar la tercera fuente.", "muted");
  add(root, "h3", "Tres comprobaciones de lectura");
  for (const question of learning.questions) {
    const fieldset = add(root, "fieldset", "", "learning-question");
    add(fieldset, "legend", question.prompt);
    if (session.unlocked < question.stage) { add(fieldset, "p", `Consulta la fuente ${question.stage} para responder.`); continue; }
    for (const id of question.evidence) {
      const button = add(fieldset, "button", `Abrir ${id}`, "button-quiet"); button.type = "button";
      button.addEventListener("click", () => { $("#missionCategory").value = "all"; $("#missionSearch").value = ""; selectEvent(id); $("#missionInvestigation").scrollIntoView({behavior:"smooth", block:"start"}); });
    }
    for (const option of question.options) {
      const label = add(fieldset, "label", "", "learning-option");
      const input = document.createElement("input"); input.type = "radio"; input.name = `learn-${question.id}`; input.value = option.id; input.checked = session.answers[question.id] === option.id;
      input.addEventListener("change", () => { session.answers[question.id] = option.id; invalidateReview(); save(); });
      label.append(input, document.createTextNode(option.label));
    }
  }
}

function renderFieldGuide(event) {
  let root = document.querySelector("#fieldGuide");
  if (!root) { root = document.createElement("div"); root.id = "fieldGuide"; document.querySelector("#missionRaw").after(root); }
  root.replaceChildren(); root.hidden = !session?.data?.learning || !event || session.fieldHelp === false;
  if (root.hidden) return;
  const fields = event.platform === "Windows" ? [
    ["EventID", "Tipo de evento: 4624 acceso aceptado; 4625 rechazado; 4663 uso de un derecho; 4660 eliminación."],
    ["TargetUserName", "Cuenta para la que se intentó iniciar sesión."],
    ["SubjectUserName", "Cuenta bajo cuyo contexto se realizó la operación."],
    ["LogonType", "3 indica un inicio de sesión de red."],
    ["ObjectName", "Ruta del objeto; permite saber qué archivo se vio afectado."],
    ["AccessMask", "0x10000 corresponde a DELETE. Requiere correlación para confirmar la eliminación."],
    ["HandleId", "Identificador del objeto abierto. Compáralo junto con equipo, cuenta, proceso y hora."],
    ["ProcessId", "Identificador del proceso, útil para correlacionar; no identifica a una persona."],
    ["SystemTime", "Hora de origen. Z significa UTC."],
  ] : event.category === "auth" ? [
    ["Failed password", "Autenticación por contraseña rechazada."],
    ["Accepted password", "Autenticación por contraseña aceptada."],
    ["for ana", "Cuenta de destino de esta autenticación."],
    ["from", "La dirección que sigue es la IP de origen registrada."],
  ] : [
    ["arch=", "Arquitectura que determina cómo interpretar el número de syscall."],
    ["syscall=", "Operación: en x86_64, 263 corresponde a unlinkat."],
    ["success=", "Resultado de la llamada al sistema; yes significa que tuvo éxito."],
    ["exit=", "Valor devuelto: unlinkat devuelve 0 si se completa correctamente."],
    ["auid=", "UID de inicio de sesión conservado para auditoría. El inventario permite asociarlo a una cuenta."],
    ["uid=", "UID real del proceso; no identifica por sí solo a una persona."],
    ["ses=", "Sesión de auditoría. No la confundas con una entrada SSH posterior."],
    ["nametype=", "DELETE identifica la función de esta ruta en la operación registrada."],
    ["name=", "Ruta del objeto afectado."],
  ];
  add(root, "h3", "Cómo leer este registro");
  const table = add(root, "table", "", "field-table");
  const body = add(table, "tbody", "");
  const visible = fields.filter(([field]) => event.raw.includes(field));
  for (const [field, description] of visible) { const row = add(body, "tr", ""); const heading = add(row, "th", field); heading.scope = "row"; add(row, "td", description); }
  const raw = document.querySelector("#missionRaw"); raw.replaceChildren();
  const tokens = visible.map(([field]) => field).sort((a,b) => b.length - a.length);
  let remaining = event.raw;
  while (remaining) {
    let position = remaining.length, matched = "";
    for (const token of tokens) { const index = remaining.indexOf(token); if (index >= 0 && index < position) { position = index; matched = token; } }
    raw.append(document.createTextNode(remaining.slice(0, position)));
    if (!matched) break;
    add(raw, "mark", matched); remaining = remaining.slice(position + matched.length);
  }
}
