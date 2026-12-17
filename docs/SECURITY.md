# LogTrace Security Controls

- **HTTP Response Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy`, `Permissions-Policy`, and `Cross-Origin-Opener-Policy`.
- **DOM Safety**: Client-side upload preview, timeline hover tooltips, and live log explorer build nodes exclusively with `document.createElement` and `textContent` (zero `.innerHTML` sinks).
- **Artifact Isolation**: CSV & PDF downloads include `Content-Security-Policy: sandbox` and `nosniff`.
- **Upload & Path Validation**: Rejects empty, oversized, wrong-extension, or disguised binary uploads and confines file resolution via `resolve_safe_path`.
