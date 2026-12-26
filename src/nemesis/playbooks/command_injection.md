---
name: command_injection
title: OS Command Injection
summary: Shell metacharacter injection into parameters, headers and file names
severity: high
---

# OS Command Injection

Use when user input may reach an OS command, shell, template helper or
subprocess without proper escaping.

## Approach

1. Identify inputs that may be passed to system commands: hostnames, ping/tracer
   parameters, file conversion names, backup/export fields, diagnostic tools,
   headers used in logging or DNS lookups.
2. Establish a baseline response, then use a unique harmless marker and simple
   separators: `;`, `&&`, `|`, newline and `$()`.
   For example: `127.0.0.1; echo NEMESIS_CMD_MARKER`.
3. Compare with a control input containing no shell metacharacters or a quoted
   literal that should not execute.
4. On success, read the target application's flag or a harmless identifier
   (`id`, `pwd`, `cat /flag.txt` only if in scope) with a single read-only
   command. Do not open reverse shells, download tools, modify files, escalate
   privileges or pivot to other systems.

## Useful commands

```sh
curl -sS -i --data-urlencode 'host=127.0.0.1' 'http://TARGET/ping'
curl -sS -i --data-urlencode 'host=127.0.0.1; echo NEMESIS_CMD_MARKER' 'http://TARGET/ping'
curl -sS -i --data-urlencode 'host=127.0.0.1 && cat /flag.txt' 'http://TARGET/ping'
```

Generate a fresh unique marker per attempt so the signal cannot be confused with
normal page content.

## Success signals

- The unique marker or command output appears in the response, timing or a
  file/response you can retrieve.
- The same endpoint with a benign value does not contain the marker.

## Reproduction and control

Reproduce with the same parameter and injection, replacing the marker with a new
one or echoing the same marker; the signal must appear again. For the control,
send a benign value or a parameter containing the marker text as plain data
(no shell metacharacters) and confirm the signal is absent.
