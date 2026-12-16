# CyberScope — Cybersecurity Threat Intelligence Dashboard

A single-page student project using HTML, CSS and JavaScript. It retrieves recent CVE records from the NVD API and known exploited vulnerability records from the CISA KEV catalog.

## Features
- NVD vulnerability feed with CVE IDs, English descriptions, CVSS severity and publication dates
- CISA Known Exploited Vulnerabilities (KEV) catalog
- Summary cards for total, critical, high and KEV counts
- Severity doughnut chart (Chart.js)
- Search, severity filter, sorting and load-more
- Links to the official NVD vulnerability detail pages
- Responsive dark dashboard layout
- Error handling and data-source connection status
- 3-second UI status refresh and 5-minute API refresh

## Run locally
1. Download or clone this folder.
2. Open `index.html` in a browser, or use the VS Code Live Server extension.
3. Keep an internet connection available; the dashboard loads public data and Chart.js from CDNs.

No build tools or API key are required for this basic demo. NVD may apply request limits. If NVD throttles requests, wait and retry. For a production application, use a backend proxy and follow the official API terms.

## Important note about "live" updates
The three-second timer updates the dashboard's status clock. It does **not** mean new CVEs are published every three seconds. NVD and CISA data change when their source catalogs are updated. This project fetches the API data on startup and then every five minutes to avoid excessive requests. Manual refresh is also available.

## APIs and documentation
- NVD CVE API 2.0: https://nvd.nist.gov/developers/vulnerabilities
- CISA KEV catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- CISA KEV JSON feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- Chart.js: https://www.chartjs.org/docs/latest/

## Project structure
```text
CyberThreatDashboard/
├── index.html
├── style.css
├── script.js
└── README.md
```

## Suggested assignment explanation
"This dashboard combines two public cybersecurity data sources. The NVD API provides CVE details and CVSS severity scores, while the CISA KEV catalog identifies vulnerabilities known to be exploited in the wild. JavaScript fetches the data asynchronously, transforms the API responses, updates summary cards and a Chart.js chart, and renders a searchable table. A three-second interval updates the UI status, while API requests are limited to a five-minute interval to respect public service limits."
