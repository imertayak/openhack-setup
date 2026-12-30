---
name: api-security
description: "Use for authorized API security review (REST/GraphQL/Swagger): endpoint and parameter discovery, deterministic injection oracles, auth/role matrix when accounts exist, and low-false-positive access-control candidates."
---

# API security testing

## Boundaries

- Prefer read-only requests; mutations only on test objects or with explicit approval.
- Do not brute-force credentials or submit real login forms without accounts provided for the engagement.
- Every access-control candidate must be marked `uncertain` until a second role/account proves the boundary.

## Tools

- `openhack-active-scan`: OpenAPI/GraphQL/Swagger discovery, JS endpoint extraction, SQLi error oracle, reflection candidate, auth-config role matrix.
- `--auth-config auth.json`: pre-authenticated role headers/cookies; engagement `credentials` are used only for safe login probing.
- Optional nuclei/ZAP integrations (`--no-nuclei`, `--with-zap`).

## Phase checklist

1. **Spec and schema:** locate `/openapi.json`, `/swagger.json`, `/api-docs`, `/v3/api-docs`, `/graphql`; parse paths and parameters; test GraphQL introspection.
2. **Endpoint/parameter inventory:** merge spec paths, JS-discovered endpoints, crawled links/forms and fuzzed API paths.
3. **Deterministic parameter checks:** bounded SQLi error oracle (baseline vs unbalanced quote vs balanced quote, repeated twice) and raw HTML reflection lead; stop on WAF blocks.
4. **Auth matrix (optional):** compare anonymous/user/admin/tenant profiles; conservative BOLA/BFLA candidates only when a sensitive route is reachable anonymously or a role differential matches policy keywords.
5. **Evidence:** store exact request/response, replay curl, parameter, status and confidence; dedupe findings by URL+CWE+parameter.

## Gates

- SQLi: `validated` only when a DB error appears for the unbalanced value, not baseline/balanced, and repeats twice.
- Reflection: raw unescaped HTML reflection is an `uncertain` lead, never a validated XSS claim.
- Authz candidates remain `uncertain` / needs-validation unless a deterministic policy boundary is proven.
