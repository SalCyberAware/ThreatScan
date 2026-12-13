# ThreatScan API

The backend's public HTTP API is described in OpenAPI 3.1 at
[`openapi/openapi.yaml`](../openapi/openapi.yaml). Load it into any OpenAPI
viewer (Swagger Editor, Redocly, Stoplight, an IDE plugin) to browse it.

The file was written by reading `backend/server.js`, the only file that
registers routes. It documents every route the code serves and nothing else.

| Method | Path | Rate limit (per client, 15 minutes) | Response |
|---|---|---|---|
| GET | `/api/health` | none | JSON |
| GET | `/api/scan/stream` | 60, shared with `POST /api/scan` | Server-Sent Events |
| GET | `/api/scan/bulk` | 10, its own bucket | Server-Sent Events |
| POST | `/api/scan` | 60, shared with `/api/scan/stream` | JSON |

## Rate limit headers

The scan endpoints use express-rate-limit 8 with `standardHeaders: true`
(IETF draft 6 headers) and `legacyHeaders: false`. Every response from those
endpoints, including 400s, carries:

- `RateLimit-Policy`, for example `60;w=900`
- `RateLimit-Limit`
- `RateLimit-Remaining`
- `RateLimit-Reset` (seconds)

A 429 response adds `Retry-After` (seconds). No `X-RateLimit-*` headers are
sent. `/api/health` is not rate limited and sends none of these.

## Errors

Every non-streaming error is a JSON object with one `error` string. The
status codes in use are 400 (invalid input or malformed JSON), 403 (foreign
`Origin` in production), 404 (unknown path), 413 (JSON body over 10 kB), 429
(rate limit) and 500 (unhandled fault, message scrubbed of filesystem paths).
On the two streaming endpoints a fault after the stream has started closes the
stream instead of sending an error body.

## How the file was checked

No CI job runs for it. It was checked locally with a throwaway script:

1. A YAML parse.
2. `openapi-spec-validator` against the OpenAPI 3.1 schema.
3. A structural check that the set of (method, path) pairs registered with
   `app.get` / `app.post` in `server.js` equals the set in the file, and that
   every local `$ref` resolves.
4. Requests with supertest against the app for the cases that return before
   any engine is called (health, each 400, 404, 413, a malformed body, the rate
   limit headers), so no upstream service was contacted.

To repeat step 2 after editing the file:

```bash
python -m venv .venv-openapi
.venv-openapi/bin/pip install openapi-spec-validator   # Windows: .venv-openapi\Scripts\pip
.venv-openapi/bin/openapi-spec-validator openapi/openapi.yaml
```

When a route is added or changed in `server.js`, update the file in the same
pull request.

## What the file cannot state exactly

- **Engine result fields.** Only `id` and `verdict` are common to every
  engine. The other fields depend on the engine and the indicator type, so
  `EngineResult` is an open object with the common optional fields listed
  (`detail`, `link`, `country`, `tags`). The engine modules in
  `backend/engines/` are the source of truth for the rest.
- **Event streams.** OpenAPI 3.1 has no way to type the individual events of a
  `text/event-stream` response. The event names and the schema of each event's
  `data` JSON are given in the descriptions and as named schemas
  (`StreamStartEvent`, `EngineResult`, `StreamDoneEvent`, `BulkStartEvent`,
  `BulkProgressEvent`, `BulkResult`, `BulkDoneEvent`).
- **`queries` sent more than once on `/api/scan/bulk`.** The code expects a
  string; a repeated parameter arrives as an array and the request fails with
  500 (`raw.split is not a function`). The file lists that 500 under the
  generic internal error. A fix would return 400 instead; it is left out here
  because this change is documentation only.
- **CORS preflight and security headers.** `OPTIONS` preflight responses come
  from the `cors` middleware and the security headers from `helmet`; neither
  is modelled as an operation.
- **Production base URL.** Only the local development server is listed.
