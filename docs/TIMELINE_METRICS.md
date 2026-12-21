# LogTrace Timeline & Anomaly Telemetry Guide

Tracks incident timeline milestones, recovery detection signals, and maximum silence gap intervals.

## Endpoints
- `GET /api/analysis/<id>/timeline-metrics`: Milestone count, critical events, and recovery detection boolean.
- `GET /api/analysis/<id>/anomaly-metrics`: Anomaly breakdown, time-gap count, and maximum silence duration.

## Formatting Utilities
- `format_cluster_count_label(count)` clamps invalid inputs to `0 clusters` safely.
- Empty timeline and anomaly arrays safely return zeroed dictionaries.
- Full pytest regression verified on Day 2 checkpoint.
