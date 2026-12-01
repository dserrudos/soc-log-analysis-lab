const timeline = document.querySelector("#timeline");
const template = document.querySelector("#eventTemplate");
const panel = document.querySelector("#reviewPanel");
const selectedIds = new Set();

function renderEvents(events) {
  timeline.replaceChildren();
  for (const item of events) {
    const fragment = template.content.cloneNode(true);
    const article = fragment.querySelector(".event");
    const checkbox = fragment.querySelector("input");
    article.id = item.id;
    article.classList.toggle("success", item.type === "success");
    article.querySelector("time").textContent = item.time;
    article.querySelector(".event-id").textContent = item.id;
    article.querySelector("h3").textContent = item.title;
    article.querySelector("p").textContent = item.summary;
    article.querySelector("code").textContent = item.raw;
    checkbox.setAttribute("aria-label", `Usar ${item.id} como evidencia`);
    checkbox.addEventListener("change", () => {
      if (checkbox.checked) selectedIds.add(item.id);
      else selectedIds.delete(item.id);
      document.querySelector("#selectedCount").textContent = `${selectedIds.size} eventos seleccionados`;
    });
    timeline.append(fragment);
  }
}

function showFeedback(items) {
  panel.replaceChildren();
  const label = document.createElement("p");
  label.className = "eyebrow";
  label.textContent = "REVISIÓN DE TU RESPUESTA";
  const title = document.createElement("h2");
  title.textContent = "Qué sabemos y qué falta";
  panel.append(label, title);
  for (const item of items) {
    const card = document.createElement("article");
    card.className = `review-item ${item.category}`;
    const category = document.createElement("span");
    category.textContent = {
      evidence: "DEMOSTRADO", inference: "HIPÓTESIS POSIBLE",
      unsupported: "NO DEMOSTRADO", correction: "AJUSTE IMPORTANTE",
      question: "PARA MEJORAR", next: "SIGUIENTE PASO"
    }[item.category] || "REVISIÓN";
    const heading = document.createElement("h3");
    heading.textContent = item.title;
    const description = document.createElement("p");
    description.textContent = item.explanation;
    card.append(category, heading, description);
    if (item.event_ids.length) {
      const sources = document.createElement("div");
      sources.className = "source-links";
      for (const id of item.event_ids) {
        const link = document.createElement("a");
        link.href = `#${id}`;
        link.textContent = id;
        sources.append(link);
      }
      card.append(sources);
    }
    panel.append(card);
  }
}

async function reviewConclusion() {
  const conclusion = document.querySelector("#conclusion").value.trim();
  if (!conclusion) {
    panel.innerHTML = "<p class='eyebrow'>REVISIÓN</p><h2>Necesito tu hipótesis</h2><p>Escribe primero qué crees que pasó.</p>";
    return;
  }
  const button = document.querySelector("#review");
  button.disabled = true;
  button.textContent = "Revisando…";
  try {
    const response = await fetch("/api/review", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ conclusion, selected_ids: [...selectedIds] })
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "No se pudo revisar la respuesta.");
    showFeedback(result.feedback);
  } catch (error) {
    panel.textContent = `No se pudo completar la revisión: ${error.message}`;
  } finally {
    button.disabled = false;
    button.textContent = "Revisar mi conclusión";
  }
}

async function loadCase() {
  try {
    const response = await fetch("case.json");
    if (!response.ok) throw new Error("Caso no disponible.");
    const data = await response.json();
    document.querySelector("#caseContext").textContent = data.context;
    renderEvents(data.events);
  } catch (error) {
    timeline.textContent = `No se pudo cargar el caso: ${error.message}`;
  }
}

document.querySelector("#review").addEventListener("click", reviewConclusion);
loadCase();
