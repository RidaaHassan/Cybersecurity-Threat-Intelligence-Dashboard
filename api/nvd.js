
export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  try {
    const response = await fetch(
      "https://vulnerability.circl.lu/api/last",
      {
        headers: {
          Accept: "application/json"
        },
        signal: AbortSignal.timeout(25000)
      }
    );

    const text = await response.text();

    if (!response.ok) {
      throw new Error(`CIRCL API error: ${response.status}`);
    }

    if (!text.trim()) {
      throw new Error("CIRCL returned an empty response");
    }

    const records = JSON.parse(text);

    if (!Array.isArray(records)) {
      throw new Error("Invalid CIRCL API response");
    }

    function calculateCVSS(vector) {
      if (typeof vector !== "string") return null;

      const parts = Object.fromEntries(
        vector.split("/").slice(1).map(item => {
          const [key, value] = item.split(":");
          return [key, value];
        })
      );

      const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
      const AC = { L: 0.77, H: 0.44 };
      const UI = { N: 0.85, R: 0.62 };

      const PR = parts.S === "C"
        ? { N: 0.85, L: 0.68, H: 0.5 }
        : { N: 0.85, L: 0.62, H: 0.27 };

      const impactValue = { H: 0.56, L: 0.22, N: 0 };

      const av = AV[parts.AV];
      const ac = AC[parts.AC];
      const pr = PR[parts.PR];
      const ui = UI[parts.UI];

      const c = impactValue[parts.C];
      const i = impactValue[parts.I];
      const a = impactValue[parts.A];

      if ([av, ac, pr, ui, c, i, a].some(v => v === undefined)) {
        return null;
      }

      const isc = 1 - (1 - c) * (1 - i) * (1 - a);

      const impact = parts.S === "C"
        ? 7.52 * (isc - 0.029) -
          3.25 * Math.pow(isc - 0.02, 15)
        : 6.42 * isc;

      if (impact <= 0) return 0;

      const exploitability = 8.22 * av * ac * pr * ui;

      const score = parts.S === "C"
        ? Math.min(1.08 * (impact + exploitability), 10)
        : Math.min(impact + exploitability, 10);

      return Math.ceil(score * 10) / 10;
    }

    function getSeverity(score) {
      if (score === null) return "Unknown";
      if (score >= 9) return "Critical";
      if (score >= 7) return "High";
      if (score >= 4) return "Medium";
      if (score > 0) return "Low";
      return "Unknown";
    }

    const normalized = records
      .filter(record => {
        const aliases = record.aliases || [];

        return (
          /^CVE-\d{4}-\d+/i.test(record.id || "") ||
          aliases.some(id => /^CVE-\d{4}-\d+/i.test(id))
        );
      })
      .map(record => {
        const cveId = (record.aliases || []).find(
          id => /^CVE-\d{4}-\d+/i.test(id)
        ) || record.id;

        const metrics = record.severity || [];

        const cvssMetric = metrics.find(
          item => item.type === "CVSS_V3"
        ) || metrics.find(
          item => item.type === "CVSS_V31"
        );

        const vector = cvssMetric?.score || "";

        const score = calculateCVSS(vector);
        const severity = getSeverity(score);

        const description =
          record.details ||
          record.summary ||
          "No description available.";

        return {
          cve: {
            id: cveId,

            published: record.published || null,

            lastModified: record.modified || null,

            descriptions: [{
              lang: "en",
              value: description
            }],

            metrics: score === null ? {} : {
              cvssMetricV31: [{
                cvssData: {
                  baseScore: score,
                  baseSeverity: severity.toUpperCase()
                }
              }]
            }
          }
        };
      });

    const resultsPerPage = Math.min(
      Math.max(Number(req.query.resultsPerPage) || 40, 1),
      200
    );

    const startIndex = Math.max(
      Number(req.query.startIndex) || 0,
      0
    );

    const page = normalized.slice(
      startIndex,
      startIndex + resultsPerPage
    );

    res.setHeader(
      "Cache-Control",
      "s-maxage=120, stale-while-revalidate=300"
    );

    return res.status(200).json({
      totalResults: normalized.length,
      resultsPerPage,
      startIndex,
      vulnerabilities: page
    });

  } catch (error) {
    console.error("CIRCL API error:", error);

    return res.status(502).json({
      error: "Unable to load vulnerability records",
      details: error.message
    });
  }
}
