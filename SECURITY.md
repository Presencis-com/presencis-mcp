# Security Policy

## Supported Versions

| Package | Version | Supported |
| :--- | :--- | :--- |
| `@presencis/mcp` | `0.8.x` | Yes |

## Security Boundaries

- **Environment-only credentials:** `PRESENCIS_API_KEY` is read strictly from the server process environment — never passed through MCP tool arguments, never echoed in errors, and HTTP redirects are rejected (`redirect: "error"`).
- **Offline signature verification:** Signed receipts returned by `api.presencis.dev` are verified locally using RFC 8785 JCS canonicalization, SHA-256 hashing, key-window bounds, and dual `Ed25519` + NIST FIPS 204 `ML-DSA-65` verification inside the pinned 128 KB WebAssembly module (`@presencis/verify`).
- **Fail-closed artifact binding:** Side artifacts returned beside a receipt are hashed locally and compared against the signed receipt digest; mismatches are refused before returning output.

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@presencis.com** (also published at [`https://presencis.dev/.well-known/security.txt`](https://presencis.dev/.well-known/security.txt) and [`Presencis-com/.github/SECURITY.md`](https://github.com/Presencis-com/.github/blob/main/SECURITY.md)). Do not open public GitHub issues for undisclosed vulnerabilities.
