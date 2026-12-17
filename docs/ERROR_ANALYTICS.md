# LogTrace Error Cluster & Severity Density Analytics

Measures fault cluster dominance ratios, repeated signature concentration, and normalized error/critical rates relative to ingested log size.

## Endpoints
- `GET /api/analysis/<id>/cluster-metrics`: Cluster repetition tally and dominant cluster flag (`>= 50%` share).
- `GET /api/analysis/<id>/severity-rates`: Normalized CRITICAL, ERROR, and WARNING rates plus elevated failure trigger.

## Threshold Validators
- `is_safe_sample_filename(name)`: Rejects relative traversal tokens and non-`.log` suffixes.
- `clamp_log_line_limit(raw)`: Clamps line query limits safely in `[10, 200000]`.
- Zero-line inputs safely return `0.0%` without division-by-zero errors.
- Full regression suite verified on Day 1 completion.
