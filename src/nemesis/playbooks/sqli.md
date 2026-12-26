---
name: sqli
title: SQL Injection
summary: Error-, boolean-, time- and UNION-based injection in web parameters
severity: high
---

# SQL Injection

Use when a request parameter, path segment, cookie, JSON field or header is
handled by a database and the response, status or timing changes with SQL syntax.

## Approach

1. Find inputs that reach the database: query/form parameters, path IDs, JSON
   bodies, cookies and headers used in lookups or authentication.
2. Establish a baseline response, then try a single quote and a balanced pair:
   `'`, `''`, `"`, `\`, `')--`.
3. Look for errors, changed row counts, different status codes, or timing.
4. Escape the current context (string, numeric, `LIKE`, `ORDER BY`) before trying
   boolean pairs such as `' AND '1'='1` vs `' AND '1'='2`.
5. For a working injection, prove data access without damaging data: use a
   harmless expression or a read-only UNION/SELECT (for example database version,
   current user, or a constant marker). Never DROP, DELETE, UPDATE or sleep for
   long periods.

## Useful commands

```sh
curl -sS -i 'http://TARGET/search?q=baseline'
curl -sS -i --data-urlencode "q=test'" 'http://TARGET/search'
curl -sS -i --data-urlencode "id=1 AND '1'='1" 'http://TARGET/item'
curl -sS -i --data-urlencode "id=1 AND '1'='2" 'http://TARGET/item'
```

`sqlmap` is installed in the sandbox. Use conservative settings if you use it,
for example `sqlmap -u 'http://TARGET/item?id=1' --batch --level 1 --risk 1
--technique=B --threads 1`, and keep requests inside the approved scope.

## Success signals

- SQL error text in the response, or a boolean pair that changes the response
  consistently while a benign control value does not.
- A read-only expression (such as a version string or a unique marker returned
  by a UNION SELECT) appearing in the response.
- A retrieved credential or flag value shown by the database response.

## Reproduction and control

Reproduce with the same parameter and payload on the same target and confirm the
signal appears again. Run a nearby negative control with the same tool and
parameter shape but a benign/constant value that should not trigger SQL (for
example the same request with a normal value or an escaped quote). The signal
must appear in the reproduction and must not appear in the control.
