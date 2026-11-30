# mcp-files: a prototype of MCP's draft file transfer extension

A small Python implementation of the draft extension `io.modelcontextprotocol/files`
(File Uploads and Downloads), written against the draft in
`modelcontextprotocol/experimental-ext-file-uploads`, `specification/draft/file-uploads.md`,
as read on 2026-11-30. The draft says anything can change.

Standard library only. Tests need pytest. No cloud account: a local S3-like store with
pre-signed URLs runs on 127.0.0.1.

```bash
python3 -m pytest -q        # 35 tests, about 20 seconds
```

## What it does

**Server middleware** (`FilesServer`) wraps ordinary tool handlers. A handler gets verified
bytes and never sees targets or requestState.

- `server/discover` advertises `upload` and `maxInlineBytes`.
- `tools/list` hides `x-mcp-file` tools from requests that did not declare the extension.
- `tools/call` accepts inline files (base64 `data`) within `maxInlineBytes`, checking size and digest.
- Checks that need no bytes run first: `maxSize`, `accept`, a digest the schema requires.
- Out-of-band files get an `upload_required` result with one pre-signed target per file
  into a staging prefix, plus a signed, expiring `requestState` that binds the tool name,
  a hash of the arguments (JSON Schema instance equality), the principal and each staging key.
- The retry follows the draft's five steps in order: verify requestState, check the
  binding, confirm the bytes with storage (size, and SHA-256 that storage computed),
  consume the requestState for tools marked unsafe to run twice, then finalize a copy and run the tool.
- Errors follow the draft's table: `-32021` for a missing capability, `-32602` for a bad,
  expired, consumed or mismatched requestState, `isError: true` for everything else.
- Download results put targets in `_meta["io.modelcontextprotocol/files"].downloads`,
  only for requests that declared `download`.

**Client transfer helper** (`FilesClient.call_tool`) does the whole flow without returning
to the model: fills in size and digest, sends small files inline, checks every target
against the draft's Targets rules before any transfer, PUTs or POSTs (multipart) the bytes,
refuses redirects, sends no retry if any transfer fails, and fails the call on a second
upload request. `FilesClient.download` checks size and digest, saves under a safe base
name, never overwrites, and never sets the execute bit.

**Local store** (`LocalObjectStore`) issues pre-signed PUT, form POST and GET URLs. Each
upload URL accepts one write of exactly the declared size before it expires.

## Tests

`tests/test_conformance.py` covers the ten conformance scenarios the draft lists
(inline, out-of-band, form target, target rejection, rejection on metadata, failed
transfer with no retry, size mismatch, consumed requestState, second upload request,
download) plus tampered, expired and mismatched requestState, empty files and argument
reordering.

## Not done yet

- Not the TypeScript SDK branch the draft names as its reference. Not wired into the
  official Python SDK either; the MCP transport here is a plain callable.
- No real S3 or R2 adapter. A real one needs signed Content-Length, a single-write
  condition (`If-None-Match: *`) and a lifecycle rule to delete unfinalized staging objects.
- `include` credentials: the client resolves `path` targets and checks origins, but holds
  no MCP credential to attach, so it refuses to transfer to an `include` target.
- The consumed-requestState record is in memory. Several server instances need a shared store.
- requestState is signed, not encrypted, and has no key rotation.
- The address check resolves the name, then connects separately, so DNS rebinding is open.
- No gateway or relay, no Tasks extension, no chained `InputRequiredResult`,
  no `anyOf`/`oneOf` file arguments, no range or resumable downloads.
- The draft's download shape has not been reviewed by the working group yet.
