# SecureImageUpload

An ASP.NET Core (.NET 10) upload service with two endpoints: one takes **PNG and JPEG only** (`.png`, `.jpg`, `.jpeg`), the other takes **PDF only** (`.pdf`).

The uploaded file is never stored. It goes through several independent checks, then gets decoded into pixels (images) or rebuilt object by object (PDFs), and the server writes a brand-new file. Anything that isn't content — metadata, comments, ICC profiles, trailing garbage, polyglot payloads, scripts, forms, attachments — physically never reaches storage.

## Running it

```powershell
# tests: 138 scenarios, attacks and legitimate uploads mixed together
dotnet test

# run locally
$env:ASPNETCORE_ENVIRONMENT = "Development"
dotnet run --project src/SecureImageUpload.Api

# local JWT for testing
dotnet user-jwts create --project src/SecureImageUpload.Api --name alice
```

```bash
curl -H "Authorization: Bearer <token>" -F "file=@photo.jpg;type=image/jpeg" http://localhost:5154/api/images
```

## Swagger UI (manual testing)

Swagger runs **in Development only**. It describes the whole API surface, so there's no reason to expose it in production.

1. `dotnet run --project src/SecureImageUpload.Api` (the `http` profile opens the browser for you) and go to <http://localhost:5154/swagger>.
2. Get a token: `dotnet user-jwts create --project src/SecureImageUpload.Api --name alice`.
3. Hit **Authorize** and paste the token without the `Bearer` prefix.
4. `POST /api/images` or `POST /api/documents` → **Try it out** → pick a file → **Execute**. Take the returned `id` and use it with the matching `GET`.

The OpenAPI document lives at <http://localhost:5154/openapi/v1.json>. Uploads are limited to 10 per minute per user (`UploadsPerMinutePerUser`), so if you test in a loop you'll start getting `429`.

## API

| Method | Path | What it does |
|---|---|---|
| `POST` | `/api/images` | `multipart/form-data` with exactly one part named `file`. Returns `201` with `id`, `contentType`, `width`, `height`, `size`. |
| `GET` | `/api/images/{id}` | Returns the image, but only to the user who uploaded it. Someone else's `id`, or one that doesn't exist, gets `404`. |
| `POST` | `/api/documents` | Same shape, for one PDF (`.pdf`, `application/pdf`). Returns `201` with `id`, `contentType`, `pages`, `size`. See [PDF documents](#pdf-documents). |
| `GET` | `/api/documents/{id}` | Returns the PDF to its owner, always as a download (`Content-Disposition: attachment`). |

All endpoints require a JWT bearer token. The two upload endpoints don't overlap: a PDF sent to `/api/images` is rejected, and so is an image sent to `/api/documents`. Error codes are deliberately coarse, so that a client can't use the responses as an oracle:

| HTTP | `error` | When |
|---|---|---|
| 400 | `bad_request` | not multipart, extra parts, no file, empty file |
| 401 | — | missing or invalid token |
| 413 | `file_too_large` | size limit exceeded |
| 415 | `unsupported_type` | name, extension, Content-Type or magic bytes say it isn't PNG/JPEG (or PDF), or they disagree |
| 422 | `invalid_image` / `invalid_document` | broken structure, active content, canary token, dimension limits, decoder failure |
| 429 | — | per-user upload limit hit |

The exact reason for a rejection only goes to the server log.

## PDF documents

`POST /api/documents` follows the same rule as the image endpoint: the client's file is never stored. PDF is a much bigger attack surface than an image, though. It can carry JavaScript, launch programs, embed other files, submit forms to a remote server and phone home when opened. So the pipeline is different.

| # | Layer | What it does | Where |
|---|---|---|---|
| 1 | Name, type, size | Name must end in `.pdf` (same name rules as images), `Content-Type` must be `application/pdf`, size up to `MaxPdfBytes` | [PdfUploadService.cs](src/SecureImageUpload.Api/Services/PdfUploadService.cs) |
| 2 | Raw bytes | `%PDF-1.x` / `%PDF-2.0` must be at byte 0 (viewers accept it anywhere in the first kilobyte, which is what polyglots use). Nothing but whitespace after the last `%%EOF`. Encrypted files are rejected, because they can't be inspected | [PdfRawScanner.cs](src/SecureImageUpload.Api/Validation/PdfRawScanner.cs) |
| 3 | Bounded decompression | Every non-image Flate stream is inflated with a hard cap and scanned for signatures, canary domains and URLs. This covers compressed object streams, where PDF objects themselves are hidden. Object and cross-reference streams get the tightest limits: one filter, 16 MB | [PdfRawScanner.cs](src/SecureImageUpload.Api/Validation/PdfRawScanner.cs) |
| 4 | Object inspection | The file is parsed with a fully managed parser (PDFsharp) and every object is walked, reachable or not. Name escapes like `/#4A#53` and hex or UTF-16 strings are decoded by the parser, so they can't hide anything | [PdfSanitizer.cs](src/SecureImageUpload.Api/Services/PdfSanitizer.cs) |
| 5 | Rebuild | Only the pages are copied into a brand-new document, and only an allow-list of page keys (content, resources, boxes, rotation). Annotations are removed from every page | [PdfSanitizer.cs](src/SecureImageUpload.Api/Services/PdfSanitizer.cs) |
| 6 | Verification | The rebuilt file is parsed again. If any action, script, annotation, form or attachment is still in it, the upload fails | [PdfSanitizer.cs](src/SecureImageUpload.Api/Services/PdfSanitizer.cs) |
| 7 | Storage and download | Same storage as images. Served as an attachment with `nosniff` and a sandbox CSP, never rendered inline on the API's origin | [DocumentEndpoints.cs](src/SecureImageUpload.Api/Endpoints/DocumentEndpoints.cs) |

What happens to PDF features:

| In the upload | Result |
|---|---|
| JavaScript (`/JS`, `/JavaScript`), `/Launch`, `/GoToR`, `/GoToE`, `/SubmitForm`, `/ImportData`, embedded files and attachments, XFA forms, RichMedia / 3D / movie / sound | Rejected as a security event. With `PdfRejectActiveContent = false` it is removed instead |
| Canary or callback domain anywhere: plain, hex string, UTF-16, inside a compressed stream or object stream | Rejected (`CanaryToken`) |
| Ordinary links (`/URI`) | Removed and logged. Rejected if `RejectExternalUrls = true` |
| `/OpenAction`, `/AA`, form fields (`/AcroForm`), bookmarks, document metadata and info, thumbnails, private application data | Removed silently |
| Page content, fonts, images | Kept as they are. Text stays selectable and searchable |

Things to know before relying on it:

- **Filled-in forms come out blank, and links, bookmarks and comments are gone.** Form values and comments are annotations, and all annotations are removed. If users upload filled PDF forms, they need to "print to PDF" first, or this endpoint isn't the right fit.
- **Digital signatures don't survive.** The stored file is a new document, so a signed PDF is no longer signed. If signatures matter, verify them on the original bytes before this step.
- **Fonts and images inside pages are copied, not re-encoded.** A file built to exploit a bug in a viewer's font or image decoder (JBIG2, JPEG 2000) would keep that payload. Only rendering every page to a bitmap and building a PDF from the bitmaps removes it. That loses the text layer and needs a native renderer (PDFium), which should run in a separate sandboxed process, not inside this API.
- **No library fingerprint.** PDFsharp adds its own `/Info` dictionary, XMP `/Metadata` packet and producer comment on save; the sanitizer blanks them out afterwards, so a stored file has no author, producer, creation date or XMP packet.
- **PDFsharp is pinned to 6.2.4**, the last release under the MIT license. 6.5.0 on NuGet is AGPL-3.0 and refuses to run without a license key. Staying on 6.2.4 means no upstream fixes unless you take the newer license.
- **Some valid PDFs will be rejected** because the parser can't read them (damaged cross-reference tables, unusual producers). They show up in the log as `DecodeFailed`.
- **Parsing can't be cancelled.** The timeout returns an error to the client, but a parse that is already running continues until it finishes. Give the container a memory limit.

## Settings (`Upload` section in appsettings)

| Setting | Default | Purpose |
|---|---|---|
| `StorageRoot` | — (required) | Storage directory. Must be outside the web root; checked at startup |
| `MaxFileBytes` | 10 MB | Maximum image size |
| `MaxWidth` / `MaxHeight` | 8000 | Maximum image dimensions |
| `MaxPixels` | 40,000,000 | Pixel cap. Decoding costs roughly 8 bytes of RAM per pixel |
| `MaxConcurrentDecodes` | 2 | Concurrent decodes |
| `ProcessingTimeoutSeconds` | 15 | Per-file processing timeout |
| `DecoderMemoryLimitMegabytes` | 512 | Single decoder allocation cap |
| `JpegQuality` | 90 | JPEG re-encode quality |
| `UploadsPerMinutePerUser` | 10 | Rate limit |
| `RejectTrailingData` | `false` | JPEG only: reject data after `EOI`. Turning it on rejects real phone photos |
| `RejectExternalUrls` | `false` | Reject images whose metadata references external URLs, and PDFs that contain any link |
| `MaxPdfBytes` | 20 MB | Maximum PDF size |
| `MaxPdfPages` | 500 | Maximum page count |
| `PdfMaxInflatedMegabytes` | 128 | Cap on the decompressed size of all non-image streams in one PDF |
| `PdfRejectActiveContent` | `true` | Reject PDFs with scripts, launch/remote actions, attachments, XFA or multimedia. `false` removes them instead |
| `ExtraCanaryDomains` | `[]` | Additional domains to block |

JWT is configured the standard way under `Authentication:Schemes:Bearer`.

## Log events

| EventId | Level | Meaning |
|---|---|---|
| 4001 `UploadSecurityEvent` | Warning | Looks like an attack: type mismatch, trailing data, active content, canary token, external URL (under the strict policy). Worth an alert in your SIEM |
| 4002 `UploadRejected` | Information | An ordinary rejection: broken file, size, name |

Each entry carries the reason, details, user, sanitized file name, size and the SHA-256 of the original. The original itself isn't stored anywhere.
