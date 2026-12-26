---
name: file_upload
title: Unrestricted File Upload
summary: Upload validation bypasses, stored files and upload-to-execution paths
severity: high
---

# Unrestricted File Upload

Use when a web application accepts file uploads and the stored file can be
retrieved, interpreted or reached by another route.

## Approach

1. Locate upload endpoints (forms, multipart APIs, profile images, import
   features) and inspect accepted fields, filename handling, size/type checks
   and where files are served from.
2. Upload a harmless text file with a unique content marker and note the
   response (path, URL, ID, error).
3. Test validation boundaries one at a time: `Content-Type`, filename extension
   (including case and double extensions), magic bytes, path traversal in the
   filename and alternate file types. Keep files harmless (text, HTML marker,
   tiny script) and do not overwrite existing system files.
4. Try to retrieve the uploaded file via the returned URL or a predictable path
   and check that its content matches the marker.
5. If the application executes uploaded files, prove it with a harmless output
   marker (for example a script printing a unique marker) and read the target
   application's flag if present. Do not establish persistence or a reverse shell.

## Useful commands

```sh
printf 'NEMESIS_UPLOAD_MARKER' > /tmp/nemesis-marker.txt
curl -sS -i -F 'file=@/tmp/nemesis-marker.txt;filename=marker.txt' \
  'http://TARGET/upload'
curl -sS -i -F 'file=@/tmp/nemesis-marker.txt;filename=marker.php' \
  'http://TARGET/upload'
curl -sS -i 'http://TARGET/uploads/marker.txt'
```

## Success signals

- A file you uploaded is publicly retrievable with your unique marker.
- An upload that should be rejected is accepted and stored.
- An uploaded file is executed or interpreted by the server and returns your
  marker or a target file's contents.

## Reproduction and control

Reproduce by uploading/fetching the same file or triggering the same handler
and showing the marker or executed output. For the control, use the same flow
with a benign file/type that should be safely handled or rejected; the marker
must not appear in the control.
