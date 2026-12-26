---
name: xss
title: Cross-Site Scripting
summary: Reflected, stored and DOM-adjacent HTML/script injection in web output
severity: medium
---

# Cross-Site Scripting (XSS)

Use when user input is reflected into HTML, attributes, scripts or stored content
without adequate encoding.

## Approach

1. Find reflection points: query parameters, path segments, form fields, JSON
   fields and stored profile/comments/posts.
2. Send a harmless unique marker first and locate exactly where it lands in the
   response (HTML body, attribute, script block, JSON).
3. Test context-appropriate probes:
   - HTML body: `<b id=x>NEMESIS_XSS</b>` then `<script>alert('NEMESIS_XSS')</script>`
   - Attribute: `" onmouseover="alert('NEMESIS_XSS')"`
   - Script/JSON: `';alert('NEMESIS_XSS');//`
   - Stored pages: submit the marker and re-fetch the page where it is displayed.
4. Use a harmless marker only. Do not attempt to steal real users' cookies or
   attack browsers outside the approved target.
5. Check whether angle brackets and quotes are encoded. A raw marker in an
   executable context is the signal.

## Useful commands

```sh
curl -sS --data-urlencode 'q=<b>NEMESIS_XSS</b>' 'http://TARGET/search'
curl -sS --data-urlencode 'q=<script>alert("NEMESIS_XSS")</script>' 'http://TARGET/search'
curl -sS 'http://TARGET/search?q=baseline'
```

For stored flows, send the marker with a normal POST, then GET the page that
renders it and inspect the response.

## Success signals

- The marker payload appears unencoded in an executable HTML/attribute/script
  context rather than as escaped text.
- A stored submission appears unencoded on a later page load.

## Reproduction and control

Reproduce by sending the same payload or re-fetching the stored page and showing
the unencoded payload in the response. For the control, use a benign text value
of the same length on the same endpoint; the payload signal must not appear in
the control.
