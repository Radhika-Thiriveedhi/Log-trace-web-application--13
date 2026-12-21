# LogTrace JSON API Reference

| Endpoint | Method | Purpose |
|---|---|---|
| `/health` | `GET` | Service readiness & SQLite analysis count |
| `/api/dashboard/summary` | `GET` | Global incident KPI metrics |
| `/api/history` | `GET` | Searchable & severity-filtered analysis index |
| `/api/samples` | `GET` | Built-in sample log catalog |
| `/api/analysis/<id>/logs` | `GET` | Filtered paginated log entries |
| `/api/analysis/<id>/summary` | `GET` | Severity counts, buckets, and anomalies |
| `/api/analysis/<id>/timeline` | `GET` | Reconstructed chronological timeline events |
| `/api/analysis/<id>/clusters` | `GET` | Grouped repeated error/warning clusters |
| `/api/reports/summary` | `GET` | Downloadable report overview |
| `/api/compare/<base>/<tgt>` | `GET` | Diff comparison JSON across two analyses |
| `/api/analysis/<id>/cluster-metrics` | `GET` | Cluster counts and dominance flag |
| `/api/analysis/<id>/severity-rates` | `GET` | Normalized CRITICAL/ERROR/WARNING percentages |
| `/api/analysis/<id>/timeline-metrics` | `GET` | Milestone count and recovery detection |
| `/api/analysis/<id>/anomaly-metrics` | `GET` | Silence gap counts and max gap seconds |
