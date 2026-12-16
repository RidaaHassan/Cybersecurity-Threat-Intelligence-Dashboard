
export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({
      error: "Method not allowed"
    });
  }

  try {
    const resultsPerPage = Math.min(
      Math.max(Number(req.query.resultsPerPage) || 40, 1),
      2000
    );

    const startIndex = Math.max(
      Number(req.query.startIndex) || 0,
      0
    );

    const params = new URLSearchParams({
      resultsPerPage: String(resultsPerPage),
      startIndex: String(startIndex),
      noRejected: "true"
    });

    const response = await fetch(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?${params}`,
      {
        headers: {
          Accept: "application/json"
        },
        signal: AbortSignal.timeout(20000)
      }
    );

    const data = await response.json();

    if (!response.ok) {
      console.error("NVD error:", data);

      return res.status(response.status).json({
        error: data.message || "NVD API request failed"
      });
    }

    res.setHeader(
      "Cache-Control",
      "s-maxage=120, stale-while-revalidate=300"
    );

    return res.status(200).json(data);

  } catch (error) {
    console.error("NVD server error:", error);

    return res.status(502).json({
      error: "Unable to connect to NVD API",
      details: error.message
    });
  }
}
