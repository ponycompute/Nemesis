---
name: ssti
title: Server-Side Template Injection
summary: Template expression injection in rendered pages, emails and parameters
severity: high
---

# Server-Side Template Injection (SSTI)

Use when user input is rendered server-side and template syntax could be
evaluated instead of treated as plain text.

## Approach

1. Identify inputs reflected in HTML, error pages, emails or PDFs, and inputs
   that may be used in templates (names, messages, search terms, URL paths).
2. Send harmless arithmetic probes for common engines:
   - `{{7*7}}`, `{{7*'7'}}` (Jinja2/Twig)
   - `${7*7}` (Freemarker/JSP EL, some JS engines)
   - `<%= 7*7 %>` (ERB)
   - `#{7*7}` (Ruby)
   - `${{7*7}}` (some Thymeleaf/JSP contexts)
3. Compare with a plain marker of the same length. A rendered `49` where the
   literal probe is expected is the signal.
4. Work out the engine and context, then prove limited access with a read-only
   expression (configuration values, environment variables, a file read only if
   it is necessary to demonstrate impact, or the application flag). Do not use
   denial-of-service payloads, destructive commands or reverse shells.

## Useful commands

```sh
curl -sS 'http://TARGET/?name=baseline'
curl -sS --data-urlencode 'name={{7*7}}' 'http://TARGET/hello'
curl -sS --data-urlencode 'name={{6*6}}' 'http://TARGET/hello'
```

## Success signals

- Template syntax is evaluated: `{{7*7}}` becomes `49`, and a nearby arithmetic
  control such as `{{6*6}}` becomes `36`.
- A read-only template expression reveals an application value or flag that a
  plain-text control does not.

## Reproduction and control

Reproduce with the exact same input field and template expression. For the
control, use the same field with plain text and with a nearby non-evaluated or
different expression; the evaluation signal must not appear in the control.
