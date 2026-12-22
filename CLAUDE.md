# roxy

Logging HTTP/HTTPS/WS/WSS proxy in Rust. Output layout and options: see README.md.

## Source layout

- `src/main.rs`: CLI options, startup, upstream TLS config
- `src/proxy.rs`: connection handling, CONNECT/TLS interception, one request/response exchange
- `src/http.rs`: HTTP/1.x head parsing and body relaying (Content-Length, chunked, until-close)
- `src/recorder.rs`: file naming, access.log, body files (decompression, sniffing, multipart hand-off)
- `src/upstream.rs`: outbound proxy (env variables as curl reads them, HTTP/HTTPS/SOCKS connect)
- `src/ws.rs`: WebSocket relay, one file per message
- `src/multipart.rs`: splitting multipart bodies into parts
- `src/mime.rs`: Content-Type to extension, from `assets/mime.types` (Apache httpd) plus overrides
- `src/sniff.rs`: extension from content (file signatures, text/JSON, protobuf)
- `src/ca.rs`: root CA and per-host certificates
- `src/instructions.rs`: trust-store and environment-variable instructions printed at startup

## Checks

Run all of these before committing or when reviewing a change:

```sh
cargo fmt --check
cargo clippy --all-targets      # expect no warnings
cargo test                      # unit tests
tests/smoke/run.sh              # end-to-end, needs internet, node and npm
```

## Smoke test (tests/smoke/run.sh)

Builds roxy, starts it on port 18883 (`ROXY_SMOKE_PORT` to change) with its own
config and log folders in `target/smoke/`, opens https://wikipedia.org in
headless Chromium via Playwright, then checks the recording:

- page loads with HTTP 200 and no request fails;
- the wikipedia.org → www.wikipedia.org redirect is recorded as `.res.301.head`;
- the root path gives an empty `<path>` (`0002_www.wikipedia.org_443_GET_.req.head`);
- the page body is decompressed HTML in `.res.200.body.html`;
- image, script and svg bodies get `.png`, `.js` and `.svg`;
- `<path>` in file names contains only `[A-Za-z0-9-]`.

It ends with `SMOKE TEST PASSED` or `SMOKE TEST FAILED` (exit code 1).
Results stay in `target/smoke/`: `summary.json`, `screenshot.png`,
`roxy.out`/`roxy.err` and the recorded `log/`. Pass another URL as the first
argument to try a different site (the file checks are written for wikipedia.org).

The browser accepts roxy's certificates through Playwright's
`ignoreHTTPSErrors`, so the CA is never added to a system trust store. Some
`CertificateUnknown` TLS alerts in `roxy.err` are normal for that reason.

The first run installs Playwright into `tests/smoke/node_modules` (git-ignored)
and downloads Chromium if it is not cached.

## Conventions

- Never mention Claude in commit messages or PR descriptions (no
  `Co-Authored-By: Claude`, no "Generated with Claude Code").
- `config/` and `log/` (a running roxy's CA and recordings) are git-ignored;
  never commit them.
- Keep README.md in sync when file naming, options or defaults change.
