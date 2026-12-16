
// ============================================
// CYBERSCOPE - THREAT INTELLIGENCE DASHBOARD
// NVD API + CISA KEV API
// ============================================

const NVD_API = "/api/nvd";
const KEV_API = "/api/kev";

const PAGE_SIZE = 40;
const API_REFRESH_MS = 5 * 60 * 1000;

let vulnerabilities = [];
let kevIds = new Set();
let kevCatalog = [];

let totalNvdResults = 0;
let visibleLimit = PAGE_SIZE;

let severityChart = null;
let lastApiFetch = 0;
let isLoading = false;
let isLoadingMore = false;

const $ = id => document.getElementById(id);

// ============================================
// HTML ESCAPE
// ============================================

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

// ============================================
// DATE FORMAT
// ============================================

function formatDate(value) {
  if (!value) return "—";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) return "—";

  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric"
  });
}

// ============================================
// GET CVSS SEVERITY
// ============================================

function getSeverity(cve) {
  const metrics = cve.metrics || {};

  const metric =
    metrics.cvssMetricV40?.[0] ||
    metrics.cvssMetricV31?.[0] ||
    metrics.cvssMetricV30?.[0] ||
    metrics.cvssMetricV2?.[0];

  if (!metric) {
    return {
      label: "Unknown",
      score: null
    };
  }

  const data = metric.cvssData || {};
  const score = Number(data.baseScore);

  let label = data.baseSeverity || metric.baseSeverity || "";

  if (!label && Number.isFinite(score)) {
    label =
      score >= 9 ? "Critical" :
      score >= 7 ? "High" :
      score >= 4 ? "Medium" :
      "Low";
  }

  label = label
    ? label.charAt(0).toUpperCase() + label.slice(1).toLowerCase()
    : "Unknown";

  if (!["Critical", "High", "Medium", "Low"].includes(label)) {
    label = "Unknown";
  }

  return {
    label,
    score: Number.isFinite(score) ? score : null
  };
}

// ============================================
// GET CVE DESCRIPTION
// ============================================

function getDescription(cve) {
  const descriptions = cve.descriptions || [];

  return descriptions.find(
    item => item.lang === "en"
  )?.value || "No English description available.";
}

// ============================================
// NORMALIZE NVD DATA
// ============================================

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

// ============================================
// FETCH NVD DATA THROUGH VERCEL
// ============================================

async function fetchNvd(startIndex = 0) {
  const params = new URLSearchParams({
    resultsPerPage: String(PAGE_SIZE),
    startIndex: String(startIndex)
  });

  const response = await fetch(
    `${NVD_API}?${params.toString()}`
  );

  if (!response.ok) {
    const error = await response.json().catch(() => ({}));

    throw new Error(
      error.error || `NVD API error: ${response.status}`
    );
  }

  return response.json();
}

// ============================================
// FETCH CISA KEV DATA THROUGH VERCEL
// ============================================

async function fetchKev() {
  const response = await fetch(KEV_API);

  if (!response.ok) {
    const error = await response.json().catch(() => ({}));

    throw new Error(
      error.error || `CISA API error: ${response.status}`
    );
  }

  return response.json();
}

// ============================================
// STATUS AND NOTIFICATION
// ============================================

function setStatus(message) {
  $("systemStatus").textContent = message;
}

let toastTimer;

function showToast(message) {
  const toast = $("toast");

  toast.textContent = message;
  toast.classList.add("show");

  clearTimeout(toastTimer);

  toastTimer = setTimeout(() => {
    toast.classList.remove("show");
  }, 3500);
}

// ============================================
// DATA SOURCE STATUS
// ============================================

function setSourceStatus(id, message, success) {
  const element = $(id);

  element.textContent = message;

  element.style.color = success
    ? "var(--green)"
    : "var(--orange)";
}

// ============================================
// INITIAL DATA LOADING
// ============================================

async function loadInitialData() {
  if (isLoading) return;

  isLoading = true;

  setStatus("Connecting to NVD and CISA data sources...");

  setSourceStatus("nvdStatus", "Loading", false);
  setSourceStatus("kevStatus", "Loading", false);

  try {
    const [nvdResult, kevResult] = await Promise.allSettled([
      fetchNvd(0),
      fetchKev()
    ]);

    let nvdSuccess = false;
    let kevSuccess = false;

    if (nvdResult.status === "fulfilled") {
      const data = nvdResult.value;

      vulnerabilities = normalizeNvd(data);

      totalNvdResults = Number(
        data.totalResults || vulnerabilities.length
      );

      nvdSuccess = true;

      setSourceStatus("nvdStatus", "Connected", true);

    } else {
      console.error("NVD error:", nvdResult.reason);

      setSourceStatus("nvdStatus", "Unavailable", false);
    }

    if (kevResult.status === "fulfilled") {
      const data = kevResult.value;

      kevCatalog = data.vulnerabilities || [];

      kevIds = new Set(
        kevCatalog.map(item => item.cveID)
      );

      kevSuccess = true;

      setSourceStatus("kevStatus", "Connected", true);

    } else {
      console.error("CISA error:", kevResult.reason);

      setSourceStatus("kevStatus", "Unavailable", false);
    }

    if (!nvdSuccess && !kevSuccess) {
      throw new Error(
        "Both data sources are unavailable. Check your deployment and API routes."
      );
    }

    vulnerabilities.sort((a, b) =>
      new Date(b.published) - new Date(a.published)
    );

    visibleLimit = PAGE_SIZE;

    lastApiFetch = Date.now();

    $("lastUpdated").textContent =
      new Date().toLocaleTimeString();

    renderAll();

    const connected = [
      nvdSuccess ? "NVD" : null,
      kevSuccess ? "CISA" : null
    ].filter(Boolean).join(" and ");

    setStatus(`Connected · ${connected} data loaded successfully`);

    $("tableMessage").textContent =
      `${vulnerabilities.length} of ${totalNvdResults} NVD records loaded.`;

  } catch (error) {
    console.error("Dashboard loading error:", error);

    setStatus(error.message);

    $("tableMessage").textContent =
      "Unable to load data. Please try refreshing.";

    showToast(error.message);

  } finally {
    isLoading = false;
  }
}

// ============================================
// METRIC CARDS
// ============================================

function renderMetrics() {
  const counts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Unknown: 0
  };

  vulnerabilities.forEach(v => {
    counts[v.severity]++;
  });

  $("totalCves").textContent =
    vulnerabilities.length.toLocaleString();

  $("criticalCount").textContent =
    counts.Critical.toLocaleString();

  $("highCount").textContent =
    counts.High.toLocaleString();

  $("kevCount").textContent =
    kevCatalog.length.toLocaleString();

  const exploitedCount = vulnerabilities.filter(
    v => kevIds.has(v.id)
  ).length;

  const share = vulnerabilities.length
    ? Math.round(
        exploitedCount / vulnerabilities.length * 100
      )
    : 0;

  $("kevShare").innerHTML =
    `${share}<small>%</small>`;

  const top = Object.entries(counts)
    .sort((a, b) => b[1] - a[1])[0];

  $("topSeverity").textContent =
    top && top[1]
      ? `${top[0]} (${top[1]})`
      : "No data";

  $("newestCve").textContent =
    vulnerabilities[0]?.id || "—";

  renderChart(counts);
}

// ============================================
// SEVERITY CHART
// ============================================

function renderChart(counts) {
  if (typeof Chart === "undefined") {
    return;
  }

  if (severityChart) {
    severityChart.destroy();
  }

  severityChart = new Chart(
    $("severityChart"),
    {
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
          }
        }
      }
    }
  );
}

// ============================================
// SEVERITY CSS CLASS
// ============================================

function severityClass(label) {
  const classes = {
    Critical: "sev-critical",
    High: "sev-high",
    Medium: "sev-medium",
    Low: "sev-low"
  };

  return classes[label] || "sev-unknown";
}

// ============================================
// SEARCH, FILTER AND SORT
// ============================================

function filteredVulnerabilities() {
  const query = $("searchInput").value
    .trim()
    .toLowerCase();

  const severity = $("severityFilter").value;
  const sort = $("sortSelect").value;

  let rows = vulnerabilities.filter(v => {
    const matchesQuery =
      !query ||
      v.id.toLowerCase().includes(query) ||
      v.description.toLowerCase().includes(query);

    const matchesSeverity =
      severity === "All" ||
      severity === v.severity;

    return matchesQuery && matchesSeverity;
  });

  rows.sort((a, b) => {
    if (sort === "score") {
      return (b.score ?? -1) - (a.score ?? -1);
    }

    return new Date(b.published) -
      new Date(a.published);
  });

  return rows;
}

// ============================================
// VULNERABILITY TABLE
// ============================================

function renderTable() {
  const rows = filteredVulnerabilities();

  const shown = rows.slice(0, visibleLimit);

  $("resultCount").textContent =
    `${rows.length} RESULTS`;

  const noMoreRecords =
    vulnerabilities.length >= totalNvdResults;

  $("loadMoreBtn").disabled =
    isLoadingMore || noMoreRecords;

  $("loadMoreBtn").textContent =
    isLoadingMore
      ? "Loading..."
      : noMoreRecords
        ? "All records loaded"
        : "Load more →";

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

  $("vulnerabilityTable").innerHTML =
    shown.map(v => {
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

            <div class="cve-desc">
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
               rel="noopener noreferrer">
              ↗
            </a>
          </td>

        </tr>
      `;
    }).join("");
}

// ============================================
// CISA KEV WATCHLIST
// ============================================

function renderKev() {
  const recent = [...kevCatalog]
    .sort((a, b) =>
      new Date(b.dateAdded) - new Date(a.dateAdded)
    )
    .slice(0, 6);

  if (!recent.length) {
    $("kevList").innerHTML = `
      <div class="empty-state">
        No CISA KEV records are currently available.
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
        ${escapeHtml(item.vulnerabilityName || item.shortDescription || "Known exploited vulnerability")}
      </p>

      <small>
        ${escapeHtml(item.vendorProject || "Unknown vendor")}
        ·
        ${escapeHtml(item.product || "Unknown product")}
      </small>

    </article>
  `).join("");
}

// ============================================
// RENDER COMPLETE DASHBOARD
// ============================================

function renderAll() {
  renderMetrics();
  renderTable();
  renderKev();
}

// ============================================
// LOAD MORE NVD RECORDS
// ============================================

async function loadMore() {
  if (
    isLoadingMore ||
    vulnerabilities.length >= totalNvdResults
  ) {
    return;
  }

  isLoadingMore = true;
  renderTable();

  try {
    const data = await fetchNvd(vulnerabilities.length);

    const extra = normalizeNvd(data);

    const knownIds = new Set(
      vulnerabilities.map(v => v.id)
    );

    const uniqueRecords = extra.filter(
      v => !knownIds.has(v.id)
    );

    vulnerabilities.push(...uniqueRecords);

    totalNvdResults = Number(
      data.totalResults || totalNvdResults
    );

    vulnerabilities.sort((a, b) =>
      new Date(b.published) - new Date(a.published)
    );

    visibleLimit += PAGE_SIZE;

    $("tableMessage").textContent =
      `${vulnerabilities.length} of ${totalNvdResults} NVD records loaded.`;

  } catch (error) {
    console.error("Load more error:", error);

    showToast(error.message);

  } finally {
    isLoadingMore = false;
    renderAll();
  }
}

// ============================================
// EVENT LISTENERS
// ============================================

$("searchInput").addEventListener("input", () => {
  visibleLimit = PAGE_SIZE;
  renderTable();
});

$("severityFilter").addEventListener("change", () => {
  visibleLimit = PAGE_SIZE;
  renderTable();
});

$("sortSelect").addEventListener("change", () => {
  renderTable();
});

$("loadMoreBtn").addEventListener("click", loadMore);

$("refreshBtn").addEventListener("click", async () => {
  if (isLoading) return;

  await loadInitialData();

  if (lastApiFetch) {
    showToast("Dashboard refreshed successfully.");
  }
});

// ============================================
// AUTOMATIC API REFRESH
// ============================================

setInterval(() => {
  if (
    !isLoading &&
    !isLoadingMore &&
    lastApiFetch &&
    Date.now() - lastApiFetch >= API_REFRESH_MS
  ) {
    loadInitialData();
  }
}, 30000);

// ============================================
// START DASHBOARD
// ============================================

loadInitialData();
