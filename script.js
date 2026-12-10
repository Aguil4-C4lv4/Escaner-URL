const reportInput = document.getElementById("reportInput");
const dropZone = document.getElementById("dropZone");
const targetSelect = document.getElementById("targetSelect");
const loadSample = document.getElementById("loadSample");
const progressFill = document.getElementById("progressFill");
const scanStage = document.getElementById("scanStage");
const scanPercent = document.getElementById("scanPercent");
const terminalLog = document.getElementById("terminalLog");
const findingsGrid = document.getElementById("findingsGrid");
const summaryList = document.getElementById("summaryList");
const scoreRing = document.getElementById("scoreRing");
const scoreValue = document.getElementById("scoreValue");
const template = document.getElementById("findingTemplate");
const clock = document.getElementById("clock");

const discoverySection = document.getElementById("discoverySection");
const paramRows = document.getElementById("paramRows");
const endpointList = document.getElementById("endpointList");
const endpointCount = document.getElementById("endpointCount");
const discoveryMeta = document.getElementById("discoveryMeta");
const discoveryStats = document.getElementById("discoveryStats");
const filterButtons = document.querySelectorAll(".discovery-filters button");

const TAG_LABELS = {
  "open-redirect": "open redirect",
  ssrf: "SSRF",
  "xss-reflected": "reflejado"
};

let loadedReports = [];
let currentDiscovery = null;
let currentFilter = "interesting";

function pushTerminal(text, tone = "") {
  const line = document.createElement("p");
  line.className = `terminal-line ${tone}`.trim();
  line.textContent = text;
  terminalLog.append(line);
}

function setStatus(label, right = "--", percent = 0) {
  progressFill.style.width = `${percent}%`;
  scanPercent.textContent = right;
  scanStage.textContent = label;
}

function scoreToColor(score) {
  if (score >= 70) {
    return "#ff5d73";
  }
  if (score >= 40) {
    return "#ffc857";
  }
  return "#55ffb0";
}

function renderSummary(items) {
  summaryList.replaceChildren();
  items.forEach(([label, value]) => {
    const item = document.createElement("div");
    item.className = "summary-item";
    const name = document.createElement("span");
    name.textContent = label;
    const strong = document.createElement("strong");
    strong.textContent = value;
    item.append(name, strong);
    summaryList.appendChild(item);
  });
}

function renderFindings(findings) {
  findingsGrid.replaceChildren();
  if (!findings.length) {
    const empty = document.createElement("p");
    empty.className = "finding-description";
    empty.textContent = "Sin observaciones para este objetivo.";
    findingsGrid.appendChild(empty);
    return;
  }

  findings.forEach((finding) => {
    const node = template.content.firstElementChild.cloneNode(true);
    node.querySelector(".finding-label").textContent = finding.category;
    node.querySelector(".finding-title").textContent = finding.title;
    node.querySelector(".finding-description").textContent = finding.description;
    node.querySelector(".finding-evidence").textContent = (finding.evidence || []).join("\n");
    node.querySelector(".finding-recommendation").textContent = finding.recommendation
      ? `Recomendacion: ${finding.recommendation}`
      : "";
    node.querySelector(".finding-note").textContent = finding.note || "";

    const severity = node.querySelector(".severity-badge");
    severity.textContent = finding.severity;
    severity.classList.add(`severity-${finding.severity}`);

    const meta = node.querySelector(".finding-meta");
    const pills = [];
    if (finding.vrt) {
      pills.push(`VRT: ${finding.vrt}`);
    }
    pills.push(finding.reportable_alone ? "Reportable solo" : "Pista / encadenar");
    pills.forEach((entry) => {
      const pill = document.createElement("span");
      pill.textContent = entry;
      meta.appendChild(pill);
    });

    findingsGrid.appendChild(node);
  });
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) {
    node.className = className;
  }
  if (text !== undefined) {
    node.textContent = text;
  }
  return node;
}

function renderParams() {
  paramRows.replaceChildren();
  const params = (currentDiscovery?.parameters || []).filter((param) => {
    if (currentFilter === "all") {
      return true;
    }
    if (currentFilter === "interesting") {
      return param.tags.length > 0;
    }
    return param.tags.includes(currentFilter);
  });

  if (!params.length) {
    const row = el("tr");
    const cell = el("td", "param-where", "Sin parámetros para este filtro.");
    cell.colSpan = 3;
    row.appendChild(cell);
    paramRows.appendChild(row);
    return;
  }

  params.forEach((param) => {
    const row = el("tr");
    const nameCell = el("td");
    nameCell.appendChild(el("code", "", param.name));

    const tagCell = el("td");
    if (!param.tags.length) {
      tagCell.appendChild(el("span", "param-where", "-"));
    }
    param.tags.forEach((tag) => tagCell.appendChild(el("span", `tag-pill tag-${tag}`, TAG_LABELS[tag] || tag)));
    (param.reasons || []).slice(0, 2).forEach((reason) => tagCell.appendChild(el("span", "param-reason", reason)));

    const whereCell = el("td");
    const places = [
      ...(param.reflections || []).map((r) => `${r.url} (${r.context})`),
      ...(param.occurrences || []).map((o) => `${o.method} ${o.url} [${o.source}]`)
    ];
    places.slice(0, 3).forEach((place) => whereCell.appendChild(el("div", "param-where", place)));
    if (param.total_occurrences > 3) {
      whereCell.appendChild(el("div", "param-where", `+${param.total_occurrences - 3} más`));
    }

    row.append(nameCell, tagCell, whereCell);
    paramRows.appendChild(row);
  });
}

function renderDiscovery(discovery) {
  currentDiscovery = discovery;
  discoverySection.hidden = !discovery;
  if (!discovery) {
    return;
  }

  const params = discovery.parameters || [];
  const endpoints = discovery.endpoints || [];
  discoveryStats.textContent = `${discovery.pages_crawled} paginas | ${params.length} params | ${discovery.requests_sent} req`;
  endpointCount.textContent = `${endpoints.length}`;

  discoveryMeta.replaceChildren();
  const robots = discovery.robots || {};
  const sec = discovery.security_txt || {};
  const lines = [
    `robots.txt: ${robots.disallow ? `${robots.disallow.length} Disallow` : `no (${robots.status ?? "sin respuesta"})`}`,
    `security.txt: ${sec.found ? `${sec.url}${sec.expired ? " (vencido)" : ""}` : "no encontrado"}`,
    `sitemaps: ${(discovery.sitemaps || []).length} | JS: ${(discovery.js_files || []).length} | forms: ${(discovery.forms || []).length}`
  ];
  ((sec.fields || {}).policy || []).forEach((policy) => lines.push(`politica: ${policy}`));
  if ((discovery.out_of_scope_hosts || []).length) {
    lines.push(`fuera de alcance (no tocados): ${discovery.out_of_scope_hosts.join(", ")}`);
  }
  lines.forEach((line) => discoveryMeta.appendChild(el("span", "", line)));

  endpointList.replaceChildren();
  endpoints.forEach((endpoint) => {
    const status = endpoint.status ? ` ${endpoint.status}` : "";
    endpointList.appendChild(
      el("p", "terminal-line dim", `${endpoint.method}${status} ${endpoint.url}  [${endpoint.sources.join(", ")}]`)
    );
  });

  renderParams();
}

filterButtons.forEach((button) =>
  button.addEventListener("click", () => {
    currentFilter = button.dataset.filter;
    filterButtons.forEach((other) => other.classList.toggle("is-active", other === button));
    renderParams();
  })
);

function showReport(report) {
  const summary = report.summary || {};
  const score = Number(summary.risk_score) || 0;
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const technologies = Array.isArray(report.technologies) ? report.technologies : [];
  const response = report.response || {};

  scoreValue.textContent = score;
  scoreRing.style.background = `radial-gradient(circle at center, rgba(4, 10, 22, 0.95) 48%, transparent 49%), conic-gradient(${scoreToColor(score)} ${score * 3.6}deg, rgba(255, 255, 255, 0.08) 0deg)`;

  renderSummary([
    ["Hallazgos", findings.length],
    ["Reportables solos", summary.reportable_alone ?? 0],
    ["Tecnologias detectadas", technologies.length],
    ...(report.discovery
      ? [["Parametros interesantes", (report.discovery.parameters || []).filter((p) => p.tags.length).length]]
      : [])
  ]);
  renderFindings(findings);
  renderDiscovery(report.discovery || null);

  terminalLog.replaceChildren();
  pushTerminal(`[report] ${report.tool || "ShadowProbe"} ${report.version || ""} -> ${report.target}`);
  if (response.status) {
    pushTerminal(`[http] ${response.status} ${response.final_url}`, "dim");
  }
  (report.log || []).forEach((line) => {
    const tone = line.startsWith("[error]") || line.startsWith("[scope]") ? "warn" : "dim";
    pushTerminal(line, tone);
  });
  technologies.forEach((tech) => {
    pushTerminal(`[tech] ${tech.name}${tech.version ? ` ${tech.version}` : ""} (${tech.sources.join(", ")})`, "dim");
  });
  if (report.tls) {
    const tls = report.tls;
    pushTerminal(
      `[tls] ${tls.version || tls.error || "sin datos"}${tls.days_left !== undefined ? `, vence en ${tls.days_left} dias` : ""}`,
      "dim"
    );
  }

  const by = summary.by_severity || {};
  setStatus(
    `${report.target} | ${summary.requests_sent ?? "?"} requests`,
    ["critical", "high", "medium", "low"].map((s) => `${s[0].toUpperCase()}:${by[s] || 0}`).join(" "),
    100
  );
}

function loadReportData(data, sourceName) {
  const reports = Array.isArray(data?.reports) ? data.reports : data?.target ? [data] : null;
  if (!reports || !reports.length) {
    terminalLog.replaceChildren();
    pushTerminal(`[error] ${sourceName} no parece un reporte de ShadowProbe`, "alert");
    return;
  }
  loadedReports = reports;
  targetSelect.replaceChildren();
  reports.forEach((report, index) => {
    const option = document.createElement("option");
    option.value = String(index);
    option.textContent = report.target;
    targetSelect.appendChild(option);
  });
  targetSelect.hidden = reports.length < 2;
  showReport(reports[0]);
}

function readFile(file) {
  if (!file) {
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    try {
      loadReportData(JSON.parse(reader.result), file.name);
    } catch (error) {
      terminalLog.replaceChildren();
      pushTerminal(`[error] no se pudo leer ${file.name}: ${error.message}`, "alert");
    }
  };
  reader.readAsText(file);
}

reportInput.addEventListener("change", () => readFile(reportInput.files[0]));

["dragenter", "dragover"].forEach((type) =>
  dropZone.addEventListener(type, (event) => {
    event.preventDefault();
    dropZone.classList.add("is-over");
  })
);
["dragleave", "drop"].forEach((type) =>
  dropZone.addEventListener(type, () => dropZone.classList.remove("is-over"))
);
dropZone.addEventListener("drop", (event) => {
  event.preventDefault();
  readFile(event.dataTransfer.files[0]);
});

targetSelect.addEventListener("change", () => {
  showReport(loadedReports[Number(targetSelect.value)]);
});

loadSample.addEventListener("click", async () => {
  try {
    const response = await fetch("./examples/sample-report.json");
    loadReportData(await response.json(), "sample-report.json");
  } catch (error) {
    pushTerminal(
      "[error] no se pudo cargar el ejemplo. Abri el visor con un servidor: python -m http.server",
      "alert"
    );
  }
});

function updateClock() {
  const now = new Date();
  clock.textContent = now.toLocaleTimeString("es-AR", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  });
}

function setupCanvas() {
  const canvas = document.getElementById("matrixCanvas");
  const ctx = canvas.getContext("2d");
  const glyphs = "01アイウエオカサタナハマヤラワZXCVBNM<>[]{}#%$";
  let columns = [];

  function resize() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    columns = Array.from({ length: Math.floor(canvas.width / 18) }, () => ({
      x: Math.random() * canvas.width,
      y: Math.random() * canvas.height,
      speed: 8 + Math.random() * 18,
      alpha: 0.2 + Math.random() * 0.5
    }));
  }

  function draw() {
    ctx.fillStyle = "rgba(2, 7, 15, 0.11)";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.font = "16px JetBrains Mono";

    columns.forEach((column) => {
      const glyph = glyphs[Math.floor(Math.random() * glyphs.length)];
      ctx.fillStyle = `rgba(85, 255, 176, ${column.alpha})`;
      ctx.fillText(glyph, column.x, column.y);
      column.y += column.speed;

      if (column.y > canvas.height + 24) {
        column.y = -20;
        column.x = Math.random() * canvas.width;
      }
    });

    requestAnimationFrame(draw);
  }

  resize();
  draw();
  window.addEventListener("resize", resize);
}

updateClock();
setInterval(updateClock, 1000);
setupCanvas();
pushTerminal("[idle] carga un reporte JSON generado por el CLI para verlo aca", "dim");
