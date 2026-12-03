# Changelog

## 2.0.0
- Replaced the basic two-tab window with a SOC-style dashboard and sidebar navigation.
- Added dashboard KPI cards, live packet-rate chart, protocol distribution, top source endpoints and recent alerts.
- Added searchable live traffic table and packet metadata detail dialog.
- Added alert severity/status filters, search, acknowledgement and resolution workflow.
- Added network analytics page with protocol and top-talker visualizations.
- Added CSV exports for packet and alert records.
- Added detection-rule reference page.
- Added backward-compatible SQLite migration for alert workflow status.
- Added database-backed summary and aggregation queries.
- Retained the existing Scapy capture pipeline, detector rules, CLI, and cross-platform launch scripts.

## 2.0.1 — UI and interface refinement
- Replaced low-contrast native message boxes with consistent dark, readable dialogs.
- Improved interface discovery to show Scapy adapter descriptions and distinguish loopback adapters.
- Added a clear warning when capturing on loopback instead of physical Wi-Fi/Ethernet.
- Improved dashboard packet-rate calculation and chart readability.
- Refined table row sizing, tooltips, scrollbars, chart sizing and protocol donut presentation.


## 2.0.2 — Capture stability and packet table fix
- Fixed Qt table sorting during row population, which could place timestamp in one row and leave metadata columns blank.
- Added bounded capture queue and background batch dispatcher.
- Added batched SQLite packet and alert writes to reduce transaction overhead.
- Batches packet notifications to the GUI and caps visible live rows at 1,200.
- Avoids redrawing all Matplotlib charts while the user is on unrelated pages.
- Added packet parser and batch-storage regression tests.
- Reduced repeated unique-port/host set calculations while detector cooldown is active.
