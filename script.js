const form = document.getElementById("scanForm");
const urlInput = document.getElementById("urlInput");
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
const deepMode = document.getElementById("deepMode");

const stageLabels = [
  "Resolviendo superficie del objetivo",
  "Enumerando headers y politicas",
  "Inspeccionando postura TLS",
  "Detectando stack visible",
  "Correlacionando riesgos"
];

const presets = {
  "vercel.com": {
    score: 24,
    goodHeaders: 5,
    criticals: 0,
    technologies: ["Next.js", "Vercel Edge", "HSTS", "CSP"],
    findings: [
      {
        label: "headers",
        title: "Cabeceras defensivas consistentes",
        severity: "low",
        description:
          "La superficie publica expone una politica de transporte seguro y directivas de contenido maduras, lo que reduce ataques de downgrade y XSS basicos.",
        meta: ["HSTS", "CSP", "X-Frame-Options", "Referrer-Policy"]
      },
      {
        label: "tls",
        title: "TLS robusto con riesgo bajo",
        severity: "low",
        description:
          "El host sugiere una configuracion moderna con redireccion a HTTPS y soporte orientado a suites recientes. La exposicion observada es minima.",
        meta: ["TLS moderno", "HTTPS enforced", "certificado valido"]
      },
      {
        label: "stack",
        title: "Tecnologias visibles bien contenidas",
        severity: "medium",
        description:
          "Aunque el stack es identificable, la huella publica no revela versiones concretas ni componentes innecesarios. Conviene seguir evitando banners detallados.",
        meta: ["Next.js", "Vercel", "Huella baja"]
      }
    ]
  },
  "github.com": {
    score: 31,
    goodHeaders: 4,
    criticals: 0,
    technologies: ["Rails", "GitHub CDN", "HSTS", "CSP"],
    findings: [
      {
        label: "headers",
        title: "Postura de navegacion endurecida",
        severity: "low",
        description:
          "El objetivo muestra varias defensas web activas frente a framing, sniffing y contenido mixto, alineadas con una plataforma madura.",
        meta: ["CSP", "nosniff", "HTTPS", "cookies seguras"]
      },
      {
        label: "exposure",
        title: "Enumeracion publica acotada",
        severity: "medium",
        description:
          "Se detectan tecnologias de alto nivel, pero sin fugas obvias de configuracion. El riesgo residual se concentra mas en componentes de aplicacion que en borde.",
        meta: ["CDN", "WAF", "Fingerprint parcial"]
      }
    ]
  },
  "owasp.org": {
    score: 42,
    goodHeaders: 3,
    criticals: 1,
    technologies: ["Cloudflare", "WordPress", "PHP"],
    findings: [
      {
        label: "headers",
        title: "Cobertura parcial de headers",
        severity: "medium",
        description:
          "La proteccion visible es aceptable, pero faltan señales de una politica de contenido mas estricta o una postura uniforme entre recursos.",
        meta: ["HSTS parcial", "CSP no consistente"]
      },
      {
        label: "stack",
        title: "Fingerprinting de stack relativamente sencillo",
        severity: "high",
        description:
          "La huella publica permite inferir CMS y runtime con cierta claridad. Eso amplifica el valor de futuros fallos conocidos sobre plugins o extensiones.",
        meta: ["WordPress", "PHP", "Superficie ampliada"]
      }
    ]
  }
};

function normalizeUrl(value) {
  try {
    const url = new URL(value.startsWith("http") ? value : `https://${value}`);
    return url;
  } catch {
    return null;
  }
}

function pushTerminal(text, tone = "") {
  const line = document.createElement("p");
  line.className = `terminal-line ${tone}`.trim();
  line.textContent = text;
  terminalLog.prepend(line);
}

function updateProgress(percent, label) {
  progressFill.style.width = `${percent}%`;
  scanPercent.textContent = `${percent}%`;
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

function renderSummary(report) {
  summaryList.innerHTML = "";

  const items = [
    ["Headers fuertes", report.goodHeaders],
    ["Hallazgos criticos", report.criticals],
    ["Tecnologias detectadas", report.technologies.length]
  ];

  items.forEach(([label, value]) => {
    const item = document.createElement("div");
    item.className = "summary-item";
    item.innerHTML = `<span>${label}</span><strong>${value}</strong>`;
    summaryList.appendChild(item);
  });
}

function renderFindings(report) {
  findingsGrid.innerHTML = "";

  report.findings.forEach((finding) => {
    const node = template.content.firstElementChild.cloneNode(true);
    node.querySelector(".finding-label").textContent = finding.label;
    node.querySelector(".finding-title").textContent = finding.title;
    node.querySelector(".finding-description").textContent = finding.description;

    const severity = node.querySelector(".severity-badge");
    severity.textContent = finding.severity;
    severity.classList.add(`severity-${finding.severity}`);

    const meta = node.querySelector(".finding-meta");
    finding.meta.forEach((entry) => {
      const pill = document.createElement("span");
      pill.textContent = entry;
      meta.appendChild(pill);
    });

    findingsGrid.appendChild(node);
  });
}

function buildGenericReport(url, isDeep) {
  const host = url.hostname.replace(/^www\./, "");
  const labels = host.split(".");
  const hostWeight = labels.join("").length;
  const tldWeight = (labels.at(-1) || "").length;
  const usesHttps = url.protocol === "https:";
  const deepBonus = isDeep ? 8 : 0;

  const score = Math.min(
    89,
    Math.max(
      18,
      22 +
        (usesHttps ? -10 : 18) +
        (hostWeight % 17) +
        (tldWeight > 3 ? 6 : 2) +
        deepBonus
    )
  );

  const technologies = [
    "HTTP Server",
    usesHttps ? "TLS endpoint" : "HTTP only",
    host.includes("shop") ? "eCommerce stack" : "Frontend framework",
    isDeep ? "DNS footprint" : "Surface fingerprint"
  ];

  const findings = [
    {
      label: "headers",
      title: usesHttps
        ? "Conviene verificar headers duros del borde"
        : "Falta reforzar transporte seguro",
      severity: usesHttps ? "medium" : "high",
      description: usesHttps
        ? "La URL usa HTTPS, pero una revision real deberia confirmar HSTS, CSP, X-Frame-Options y politicas de referrer de forma explicita."
        : "El objetivo no declara HTTPS en la URL ingresada. Eso expone el trafico a intercepcion y elimina garantias minimas de transporte seguro.",
      meta: usesHttps
        ? ["Revisar HSTS", "Validar CSP", "Bloquear mixed content"]
        : ["Sin HTTPS", "Riesgo MITM", "Redireccion obligatoria"]
    },
    {
      label: "stack",
      title: "La tecnologia visible requiere confirmacion backend",
      severity: "medium",
      description:
        "Desde HTML puro podemos perfilar el objetivo, pero la enumeracion real de tecnologias, puertos y certificados necesita backend o funciones serverless para evitar limites del navegador.",
      meta: ["Necesita API", "CORS limita checks", "Port scan server-side"]
    },
    {
      label: "config",
      title: "Base util para un escaneo real",
      severity: score >= 55 ? "high" : "low",
      description:
        "La interfaz ya organiza riesgo, consola operativa y bloques de hallazgos. El siguiente paso natural es conectar endpoints que consulten headers, TLS y servicios expuestos.",
      meta: ["Next.js API routes", "SSL/TLS parser", "Tech fingerprint"]
    }
  ];

  return {
    score,
    goodHeaders: usesHttps ? 2 : 0,
    criticals: usesHttps ? 0 : 1,
    technologies,
    findings
  };
}

async function runScan(urlValue) {
  const url = normalizeUrl(urlValue);
  if (!url) {
    pushTerminal("[error] URL invalida. Usa un formato como https://sitio.com", "alert");
    return;
  }

  const deep = deepMode.checked;
  const key = url.hostname.replace(/^www\./, "");
  const report = presets[key] || buildGenericReport(url, deep);
  const stages = deep ? stageLabels : stageLabels.slice(0, 3);

  terminalLog.innerHTML = "";
  findingsGrid.innerHTML = "";
  scoreValue.textContent = "--";
  renderSummary({ goodHeaders: "--", criticals: "--", technologies: [] });

  pushTerminal(`[init] objetivo cargado -> ${url.href}`);
  pushTerminal(
    deep
      ? "[mode] deep scan habilitado: se intensifica correlacion de superficie"
      : "[mode] quick scan habilitado: enumeracion ligera",
    "dim"
  );

  for (let index = 0; index < stages.length; index += 1) {
    const percent = Math.round(((index + 1) / stages.length) * 100);
    const stage = stages[index];
    updateProgress(percent, stage);
    pushTerminal(`[step ${index + 1}] ${stage}`);
    await new Promise((resolve) => setTimeout(resolve, 650));
  }

  scoreValue.textContent = report.score;
  scoreRing.style.background = `radial-gradient(circle at center, rgba(4, 10, 22, 0.95) 48%, transparent 49%), conic-gradient(${scoreToColor(report.score)} ${report.score * 3.6}deg, rgba(255, 255, 255, 0.08) 0deg)`;

  renderSummary(report);
  renderFindings(report);

  pushTerminal(`[done] risk score calculado -> ${report.score}/100`, report.score > 55 ? "alert" : "dim");
  pushTerminal(
    report.criticals > 0
      ? `[warn] se observaron ${report.criticals} hallazgos de atencion prioritaria`
      : "[ok] no se detectaron hallazgos criticos en esta pasada",
    report.criticals > 0 ? "warn" : "dim"
  );
}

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

document.querySelectorAll("[data-demo-url]").forEach((button) => {
  button.addEventListener("click", () => {
    urlInput.value = button.dataset.demoUrl;
    urlInput.focus();
  });
});

form.addEventListener("submit", (event) => {
  event.preventDefault();
  runScan(urlInput.value);
});

updateClock();
setInterval(updateClock, 1000);
setupCanvas();
runScan("https://vercel.com");
