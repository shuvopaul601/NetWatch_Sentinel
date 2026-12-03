NETWATCH SENTINEL 2.0
====================

See README.md for complete overview, features, architecture, installation,
GUI/CLI usage, configuration, database, testing and limitations.

NetWatch Sentinel provides live packet metadata capture, heuristic anomaly
detection, SQLite logging, a SOC-style dashboard, alert acknowledgement and
resolution, network analytics, and CSV exports.

Supported target operating systems: Windows, Linux and macOS.


2.0.2 STABILITY NOTES
- Fixed Qt table sorting during row population, preventing blank metadata columns.
- Capture uses a bounded queue and background batch dispatcher.
- SQLite packet and alert writes are batched to reduce disk transaction overhead.
- GUI packet updates are batched and visible rows are capped at 1,200.
- Charts are refreshed only on Dashboard and Analytics pages to reduce GUI load.
- Queue overflow drops packets rather than allowing unlimited memory growth.
- Only packet metadata is stored; raw payloads are not retained.
