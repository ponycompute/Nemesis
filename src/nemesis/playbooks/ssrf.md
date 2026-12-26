---
name: ssrf
title: Server-Side Request Forgery
summary: Coercing the server into requesting attacker-chosen internal or external hosts
severity: high
---

# Server-Side Request Forgery (SSRF)

Use when the application fetches a URL, host or resource chosen from user input —
webhooks, URL preview, PDF/image fetchers, "import from URL", avatar-by-URL,
XML/SVG parsers, open redirects used by a backend, or any parameter that names a
server, port or path the backend then requests.

## Approach

1. Find parameters that make the server fetch something: `url`, `uri`, `next`,
   `dest`, `redirect`, `host`, `path`, `image`, `feed`, `callback`, `webhook`,
   `proxy`, or a request body / XML that carries a URL.
2. Point the parameter at an in-scope address with an unusual path, so the
   server-side request is visible in the response, status or timing.
3. Try internal targets the server can reach but you cannot: `127.0.0.1`,
   `localhost`, `169.254.169.254` (cloud metadata), other in-scope hosts and
   non-web ports. Keep every target inside the approved scope.
4. Escalate to reading a response: an error echoing the fetched body, a status or
   timing difference between a reachable and an unreachable internal target, or
   metadata and credentials returned in the page.

## Useful commands

- Point a fetcher at an in-scope internal address:
  `curl -sS -i "http://TARGET/fetch?url=http://127.0.0.1:PORT/"`
- Compare a reachable vs an unreachable internal port by status or timing.
- For blind SSRF, use a distinctive in-scope path and confirm the hit server-side.

## Signals and confirmation

The proof is content or behaviour only an internal request explains: the body of
an internal-only page, a cloud metadata document, a banner from a non-public
port, or a consistent timing or status difference between a reachable and an
unreachable internal target.

For the negative control, keep the request identical but swap the internal or
attacker-chosen target for a benign in-scope value the server may fetch (or an
address that does not exist); the internal content or signal must appear only in
the reproduction, never in the control.
