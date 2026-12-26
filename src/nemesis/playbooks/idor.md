---
name: idor
title: Insecure Direct Object Reference
summary: Access control gaps on object IDs, API routes, files and account resources
severity: medium
---

# Insecure Direct Object Reference (IDOR)

Use when the application exposes object identifiers (numeric IDs, UUIDs,
usernames, order numbers, file names) and returns object data without checking
that the requester is authorized.

## Approach

1. Map authenticated and unauthenticated routes that take an object identifier:
   query parameters, path segments, JSON bodies, cookies and API versions.
2. Establish a baseline by requesting a known valid object with your current
   session (or unauthenticated if the app allows it).
3. Change only the identifier to another plausible value (`2`, `+1`, another
   UUID/name) and compare the response, status and content.
4. Do not mass-enumerate or modify data. Test a small number of adjacent IDs and
   stop as soon as you can prove unauthorized access to another object's data.
5. If authentication is involved, inspect login/session behavior only through
   normal HTTP requests and keep within scope.

## Useful commands

```sh
curl -sS -i 'http://TARGET/api/orders/1'
curl -sS -i 'http://TARGET/api/orders/2'
curl -sS -i -H 'Cookie: session=VALUE' 'http://TARGET/account/1'
curl -sS -i -X POST -H 'Content-Type: application/json' \
  --data '{"user_id": 2}' 'http://TARGET/api/profile'
```

## Success signals

- Changing the identifier returns another object's data (name, email, order,
  file contents or a flag) that the original session should not see.
- The baseline object still works normally, while a non-existent ID fails.

## Reproduction and control

Reproduce with the same request and target identifier that returned the other
object's data. For the control, use the same route with a benign value or a
non-existent identifier that should fail; the leaked data or flag must appear
only in the reproduction, never in the control.
