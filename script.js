
// CyberScope — NVD + CISA KEV threat intelligence dashboard

const NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEV_API = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

const PAGE_SIZE = 40;
const API_REFRESH_MS = 5 * 60 * 1000;
const UI_REFRESH_MS = 3000;

let vulnerabilities = [];
let kevIds = new Set();
let kevCatalog = [];
let visibleLimit = PAGE_SIZE;
let severityChart = null;
let lastApiFetch = 0;
let isLoading = false;
let isLoadingMore = false;
let totalNvdResults = 0;

const $ = (id) => document.getElementById(id);
const number = (value) => Number(value || 0).toLocaleString();

function getSeverity(cve) {
  const metrics = cve.metrics || {};

  const metric =
    metrics.cvssMetricV40?.[0] ||
    metrics.cvssMetricV31?.[0] ||
    metrics.cvssMetricV30?.[0] ||
    metrics.cvssMetricV2?.[0];

  if (!metric) {
    return { label: "Unknown", score: null };
  }

  const data = metric.cvssData || {};
  const score = Number(data.baseScore);

  let label = data.baseSeverity || metric.baseSeverity || "";

  if (!label && Number.isFinite(score)) {
    label =
      score >= 9 ? "Critical" :
      score >= 7 ? "High" :
      score >= 4 ? "Medium" : "Low";
  }

  return {
    label: label
      ? label[0].toUpperCase() + label.slice(1).toLowerCase()
      : "Unknown",
    score: Number.isFinite(score) ? score : null
  };
}

function getDescription(cve) {
  const descriptions = cve.descriptions || [];

  return descriptions.find(item => item.lang === "en")?.value ||
    "No English description is available.";
}

function formatDate(dateString) {
  if (!dateString) return "—";

  const date = new Date(dateString);

  if (Number.isNaN(date.getTime())) return "—";

  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric"
  });
}

function severityClass(label) {
  return ({
    Critical: "sev-critical",
    High: "sev-high",
    Medium: "sev-medium",
    Low: "sev-low"
  })[label] || "sev-unknown";
}

// Fetch vulnerability records from NVD
async function fetchNvd(startIndex = 0) {
  const params = new URLSearchParams({
    resultsPerPage: String(PAGE_SIZE),
    startIndex: String(startIndex),
    noRejected: "true"
  });

  const response = await fetch(
    `${NVD_API}?${params.toString()}`,
    {
      headers: {
        "Accept": "application/json"
      }
    }
  );

  if (!response.ok) {
    throw new Error(`NVD request failed (${response.status})`);
  }

  return response.json();
}

// Fetch CISA Known Exploited Vulnerabilities
async function fetchKev() {
  const response = await fetch(KEV_API, {
    headers: {
      "Accept": "application/json"
    }
  });

  if (!response.ok) {
    throw new Error(`CISA request failed (${response.status})`);
  }

  return response.json();
}

// Convert NVD response into dashboard records
function normalizeNvd(data) {
  return (data.vulnerabilities || []).map(item => {
    const cve = item.cve;
    const severity = getSeverity(cve);

    return {
      id: cve.id,
      description: getDescription(cve),
      severity: severity.label,
      score: severity.score,
      published: cve.published,
      modified: cve.lastModified,
      url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`
    };
  });
}

// Load initial dashboard data
async function loadInitialData() {
  if (isLoading) return;

  isLoading = true;

  setStatus("Fetching vulnerability and exploited-threat data…");

  $("nvdStatus").textContent = "Loading";
  $("kevStatus").textContent = "Loading";

  try {
    const [nvdResult, kevResult] = await Promise.allSettled([
      fetchNvd(0),
      fetchKev()
    ]);

    if (nvdResult.status === "fulfilled") {
      vulnerabilities = normalizeNvd(nvdResult.value)
        .sort((a, b) =>
          new Date(b.published) - new Date(a.published)
        );

      totalNvdResults = Number(
        nvdResult.value.totalResults || vulnerabilities.length
      );

      $("nvdStatus").textContent = "Connected";
      $("nvdStatus").style.color = "var(--green)";
    } else {
      $("nvdStatus").textContent = "Unavailable";
      $("nvdStatus").style.color = "var(--orange)";
      console.error(nvdResult.reason);
    }

    if (kevResult.status === "fulfilled") {
      kevCatalog = kevResult.value.vulnerabilities || [];

      kevIds = new Set(
        kevCatalog.map(item => item.cveID)
      );

      $("kevStatus").textContent = "Connected";
      $("kevStatus").style.color = "var(--green)";
    } else {
      $("kevStatus").textContent = "Unavailable";
      $("kevStatus").style.color = "var(--orange)";
      console.error(kevResult.reason);
    }

    if (!vulnerabilities.length && !kevCatalog.length) {
      throw new Error(
        "Both data sources could not be reached. Check your internet connection and try again."
      );
    }

    lastApiFetch = Date.now();
    visibleLimit = PAGE_SIZE;

    renderAll();

    $("lastUpdated").textContent =
      new Date().toLocaleTimeString();

    setStatus(
      "Connected · Public cybersecurity data loaded successfully"
    );

    $("tableMessage").textContent =
      `${vulnerabilities.length.toLocaleString()} of ${totalNvdResults.toLocaleString()} available NVD records loaded.`;

  } catch (error) {
    setStatus(error.message);

    $("tableMessage").textContent =
      "Unable to load data. Please try refreshing.";

    showToast(error.message);

  } finally {
    isLoading = false;
  }
}

function setStatus(message) {
  $("systemStatus").textContent = message;
}

// Update dashboard statistics
function renderMetrics() {
  const counts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Unknown: 0
  };

  vulnerabilities.forEach(v => counts[v.severity]++);

  $("totalCves").textContent =
    number(vulnerabilities.length);

  $("criticalCount").textContent =
    number(counts.Critical);

  $("highCount").textContent =
    number(counts.High);

  $("kevCount").textContent =
    number(kevCatalog.length);

  const loadedKev = vulnerabilities.filter(
    v => kevIds.has(v.id)
  ).length;

  const share = vulnerabilities.length
    ? Math.round((loadedKev / vulnerabilities.length) * 100)
    : 0;

  $("kevShare").innerHTML = `${share}<small>%</small>`;

  const top = Object.entries(counts)
    .sort((a, b) => b[1] - a[1])[0];

  $("topSeverity").textContent =
    top && top[1] ? `${top[0]} (${top[1]})` : "No data";

  $("newestCve").textContent =
    vulnerabilities[0]?.id || "—";

  renderChart(counts);
}

// Create severity chart
function renderChart(counts) {
  if (typeof Chart === "undefined") {
    $("chartLegend").innerHTML =
      "<span>Chart library unavailable — statistics are still shown below.</span>";
    return;
  }

  const canvas = $("severityChart");

  if (severityChart) {
    severityChart.destroy();
  }

  severityChart = new Chart(canvas, {
    type: "doughnut",

    data: {
      labels: Object.keys(counts),

      datasets: [{
        data: Object.values(counts),

        backgroundColor: [
          "#ff647c",
          "#ffad66",
          "#eacb70",
          "#52d6e8",
          "#65748b"
        ],

        borderColor: "#101a2a",
        borderWidth: 4,
        hoverOffset: 5
      }]
    },

    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "72%",

      plugins: {
        legend: {
          display: false
        },

        tooltip: {
          backgroundColor: "#07111e",
          titleColor: "#edf4ff",
          bodyColor: "#a9b8cb",
          padding: 10
        }
      }
    }
  });
}

// Search, filter and sort vulnerabilities
function filteredVulnerabilities() {
  const query = $("searchInput").value.trim().toLowerCase();
  const severity = $("severityFilter").value;
  const sort = $("sortSelect").value;

  let rows = vulnerabilities.filter(v => {
    const matchesQuery =
      !query ||
      v.id.toLowerCase().includes(query) ||
      v.description.toLowerCase().includes(query);

    return matchesQuery &&
      (severity === "All" || v.severity === severity);
  });

  rows.sort((a, b) =>
    sort === "score"
      ? (b.score ?? -1) - (a.score ?? -1)
      : new Date(b.published) - new Date(a.published)
  );

  return rows;
}

// Display vulnerability table
function renderTable() {
  const rows = filteredVulnerabilities();
  const shown = rows.slice(0, visibleLimit);

  $("resultCount").textContent =
    `${rows.length} RESULTS`;

  $("loadMoreBtn").disabled =
    isLoadingMore ||
    vulnerabilities.length >= totalNvdResults;

  $("loadMoreBtn").innerHTML = isLoadingMore
    ? "Loading…"
    : (
      vulnerabilities.length >= totalNvdResults
        ? "All records loaded"
        : 'Load more <span>→</span>'
    );

  if (!shown.length) {
    $("vulnerabilityTable").innerHTML = `
      <tr>
        <td colspan="6" class="empty-state">
          No matching vulnerabilities found.
        </td>
      </tr>
    `;
    return;
  }

  $("vulnerabilityTable").innerHTML = shown.map(v => {
    const exploited = kevIds.has(v.id);

    return `
      <tr>
        <td>
          <a class="cve-link"
             href="${v.url}"
             target="_blank"
             rel="noopener noreferrer">
            ${escapeHtml(v.id)}
          </a>

          <div class="cve-desc"
               title="${escapeHtml(v.description)}">
            ${escapeHtml(v.description)}
          </div>
        </td>

        <td>
          <span class="severity ${severityClass(v.severity)}">
            ${escapeHtml(v.severity)}
          </span>
        </td>

        <td class="score">
          ${v.score === null ? "—" : v.score.toFixed(1)}
        </td>

        <td>${formatDate(v.published)}</td>

        <td>
          ${
            exploited
              ? '<span class="kev-yes">● YES</span>'
              : '<span class="kev-no">— NO</span>'
          }
        </td>

        <td>
          <a class="row-open"
             href="${v.url}"
             target="_blank"
             rel="noopener noreferrer"
             aria-label="Open ${escapeHtml(v.id)}">
            ↗
          </a>
        </td>
      </tr>
    `;
  }).join("");
}

// Display CISA KEV watchlist
function renderKev() {
  const recent = [...kevCatalog]
    .sort((a, b) =>
      new Date(b.dateAdded) - new Date(a.dateAdded)
    )
    .slice(0, 6);

  if (!recent.length) {
    $("kevList").innerHTML = `
      <div class="empty-state">
        CISA KEV data is not available right now.
      </div>
    `;
    return;
  }

  $("kevList").innerHTML = recent.map(item => `
    <article class="kev-item">

      <div class="kev-item-top">

        <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.cveID)}"
           target="_blank"
           rel="noopener noreferrer">
          ${escapeHtml(item.cveID)}
        </a>

        <span class="kev-date">
          ADDED ${formatDate(item.dateAdded)}
        </span>

      </div>

      <p>
        ${escapeHtml(
          item.vulnerabilityName ||
          item.shortDescription ||
          "Known exploited vulnerability"
        )}
      </p>

      <small>
        ${escapeHtml(item.vendorProject || "Vendor not specified")}
        ·
        ${escapeHtml(item.product || "Product not specified")}
      </small>

    </article>
  `).join("");
}

function renderAll() {
  renderMetrics();
  renderTable();
  renderKev();
}

// Prevent HTML injection in API-provided text
function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

// Toast notifications
let toastTimer;

function showToast(message) {
  const toast = $("toast");

  toast.textContent = message;
  toast.classList.add("show");

  clearTimeout(toastTimer);

  toastTimer = setTimeout(
    () => toast.classList.remove("show"),
    3600
  );
}

// Search event
$("searchInput").addEventListener("input", () => {
  visibleLimit = PAGE_SIZE;
  renderTable();
});

// Severity filter event
$("severityFilter").addEventListener("change", () => {
  visibleLimit = PAGE_SIZE;
  renderTable();
});

// Sorting event
$("sortSelect").addEventListener("change", renderTable);

// Load more button
$("loadMoreBtn").addEventListener("click", async () => {
  if (
    isLoadingMore ||
    vulnerabilities.length >= totalNvdResults
  ) {
    return;
  }

  isLoadingMore = true;
  renderTable();

  try {
    const nextPage = await fetchNvd(vulnerabilities.length);
    const extra = normalizeNvd(nextPage);

    const knownIds = new Set(
      vulnerabilities.map(item => item.id)
    );

    vulnerabilities = vulnerabilities
      .concat(extra.filter(item => !knownIds.has(item.id)))
      .sort((a, b) =>
        new Date(b.published) - new Date(a.published)
      );

    totalNvdResults = Number(
      nextPage.totalResults || totalNvdResults
    );

    visibleLimit += PAGE_SIZE;

    $("tableMessage").textContent =
      `${vulnerabilities.length.toLocaleString()} of ${totalNvdResults.toLocaleString()} available NVD records loaded.`;

  } catch (error) {
    showToast(
      `Could not load more records: ${error.message}`
    );

  } finally {
    isLoadingMore = false;
    renderAll();
  }
});

// Refresh button
$("refreshBtn").addEventListener("click", async () => {
  await loadInitialData();

  if (lastApiFetch) {
    showToast("Dashboard data refreshed.");
  }
});

// Update interface clock every 3 seconds
setInterval(() => {
  const stamp = new Date().toLocaleTimeString();
  const time = $("lastUpdated");

  if (lastApiFetch) {
    time.title =
      `Last successful API fetch: ${new Date(lastApiFetch).toLocaleString()}`;
  }

  const status = $("systemStatus");

  if (status.textContent.startsWith("Connected")) {
    status.textContent =
      `Connected · Monitoring public data · ${stamp}`;
  }
}, UI_REFRESH_MS);

// Initial data load
loadInitialData();

// Refresh API data every 5 minutes
setInterval(() => {
  if (Date.now() - lastApiFetch >= API_REFRESH_MS) {
    loadInitialData();
  }
}, API_REFRESH_MS);
