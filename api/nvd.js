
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

    const apiUrl =
      `https://services.nvd.nist.gov/rest/json/cves/2.0?${params}`;

    const response = await fetch(apiUrl, {
      method: "GET",
      headers: {
        "Accept": "application/json",
        "User-Agent": "CyberScope-Threat-Intelligence/1.0"
      },
      signal: AbortSignal.timeout(25000)
    });

    // Read response as text first.
    const responseText = await response.text();

    // Check HTTP status.
    if (!response.ok) {
      console.error(
        "NVD HTTP Error:",
        response.status,
        responseText.slice(0, 500)
      );

      return res.status(502).json({
        error: "NVD API rejected the request",
        upstreamStatus: response.status,
        details: responseText.slice(0, 300)
      });
    }

    // Prevent empty JSON parsing errors.
    if (!responseText || !responseText.trim()) {
      return res.status(502).json({
        error: "NVD returned an empty response"
      });
    }

    // Safely parse JSON.
    let data;

    try {
      data = JSON.parse(responseText);
    } catch (parseError) {
      console.error("NVD JSON Parse Error:", parseError);

      return res.status(502).json({
        error: "NVD returned invalid JSON",
        details: responseText.slice(0, 300)
      });
    }

    // Validate NVD response.
    if (!Array.isArray(data.vulnerabilities)) {
      return res.status(502).json({
        error: "Invalid NVD response format"
      });
    }

    res.setHeader(
      "Cache-Control",
      "s-maxage=120, stale-while-revalidate=300"
    );

    return res.status(200).json(data);

  } catch (error) {
    console.error("NVD Server Error:", error);

    return res.status(502).json({
      error: "Unable to connect to NVD API",
      details: error.message
    });
  }
}
