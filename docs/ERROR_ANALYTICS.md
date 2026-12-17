# LogTrace Error Cluster & Severity Density Analytics

Measures fault cluster dominance ratios, repeated signature concentration, and normalized error/critical rates relative to ingested log size.

## Endpoints
- `GET /api/analysis/<id>/cluster-metrics`: Cluster repetition tally and dominant cluster flag (`>= 50%` share).
- `GET /api/analysis/<id>/severity-rates`: Normalized CRITICAL, ERROR, and WARNING rates plus elevated failure trigger.
