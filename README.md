# roxy

A logging HTTP(S)/WS(S) proxy. It decrypts HTTPS and WSS using its own CA
and records every exchange to disk.

```sh
cargo build --release
./target/release/roxy                 # listens on 127.0.0.1:8883
./target/release/roxy -l 0.0.0.0 -p 3128 --log-dir /tmp/roxy-log
```

On first start roxy creates `config/roxy-ca.crt` (PEM), `roxy-ca.cer` (DER) and
`roxy-ca.key`, then prints how to trust the CA on Ubuntu, macOS and Windows
(run with `--show-trust` to print this again). On every start it prints the
environment variables that make clients use the proxy.

## Output

```
log/access.log                                    Apache "combined" format
log/<client_ip>/<YYYYMMDD_HHMM>/                  one folder per roxy start
    0001_<host>_<port>_<method>_<path>.req.head                  request line + headers (as sent upstream)
    0001_<host>_<port>_<method>_<path>.req.body[.<ext>]          request body
    0001_<host>_<port>_<method>_<path>.res.<code>.head           response status + headers (exact bytes, incl. 1xx)
    0001_<host>_<port>_<method>_<path>.res.<code>.body[.<ext>]   response body
    0001_..._.req.body.001[.<field>][.<ext>]                     multipart parts (also .res.<code>.body.NNN)
    0001_..._.req.body.001.<ext>, 0001_..._.res.101.body.002.<ext>  WebSocket messages
```

* Example: `0003_api.example.com_443_DELETE_users-42.res.404.body.json`.
* `<code>` is the final response status (200, 404, ...; 101 for WebSockets,
  502 when roxy could not reach the server).
* `<path>` is the request path without the query string (`?...`) and without
  the leading `/`, so it is empty for `/`. The full URL is in `.req.head` and
  `access.log`. `<method>` is the HTTP method. In both,
  every character outside `[A-Za-z0-9]` becomes `-`. The host keeps its dots.
  `<path>` is cut to `--max-path-len` characters (default 120). If needed it is
  cut further so the file name stays within the usual 255-byte filesystem limit.
* `<ext>` comes from the body's `Content-Type`, using Apache httpd's
  [`mime.types`](assets/mime.types) plus a few overrides for common web types
  (see `src/mime.rs`), e.g. `.res.200.body.json`, `.res.200.body.xlsx`, `.res.200.body.jpg`.
  `+json`/`+xml` types get `.json`/`.xml`, and other `text/*` types get `.txt`.
* If the `Content-Type` is missing, unknown or `application/octet-stream`, roxy
  guesses the extension from the content (`src/sniff.rs`):
  1. file signatures: png, jpg, gif, webp, pdf, zip (xlsx/docx/pptx/epub), gz,
     zst, wasm, woff2, mp4, ...;
  2. text: json (only if it parses), xml, svg, html, else txt;
  3. protobuf: binary that parses completely as protobuf wire format → `.pb`.
  If nothing matches there is no extension (`.bin` for octet-stream).
* Body files are only created when there is a body. Chunked framing is removed,
  and `gzip`/`deflate`/`br` content encoding is decoded unless `--raw-bodies` is set.
  A body left encoded (because of `--raw-bodies`, or a coding roxy can't decode
  such as `zstd`) gets the coding as an extra extension: `.res.200.body.json.gz`,
  `.res.200.body.json.zst`.
* Multipart bodies (`multipart/form-data` uploads, `multipart/byteranges`,
  `multipart/mixed`, ...) are kept whole and are also split into one file per
  part, numbered from `.001`. Nested multiparts become `.002.001`, and base64
  parts are decoded.
  * `<field>` is the form field name: characters outside `[A-Za-z0-9]` become
    `-`, cut to 20 characters.
  * `<ext>` comes from the part's `Content-Type`. If the type is missing or
    `application/octet-stream`, roxy uses the extension of the uploaded file
    name, or else guesses from the content as above.
  * Splitting happens after decompression and only for bodies up to
    `--multipart-max-mb` (default 20 MB). Bigger bodies are recorded whole
    but not split.
* WebSocket messages are written one per file: `.req.body.NNN.<ext>` for
  client→server and `.res.101.body.NNN.<ext>` for server→client. One counter
  is shared by both directions, so the numbers show the order of the
  conversation.
  * Up to 999 messages per connection are recorded; roxy prints a warning
    when it stops.
  * Fragmented messages are joined, and `permessage-deflate` is decompressed.
  * Ping, pong and close frames are not recorded.
  * `<ext>`: text messages get json/xml/html/txt; binary messages are guessed
    as above, else `.bin`.
* Sequence numbers are counted per client IP within a session.

## Options

```
-l, --listen <IP>        listen address (default 127.0.0.1)
-p, --port <PORT>        default 8883
    --config-dir <DIR>   default ./config
    --log-dir <DIR>      default ./log
    --max-path-len <N>   default 120
    --multipart-max-mb <MB>  split multipart bodies up to this size (default 20)
-k, --insecure           don't verify upstream (and upstream proxy) certificates
    --upstream-proxy <URL>   send all upstream traffic through this proxy
    --upstream-no-proxy <LIST>  hosts to reach directly (overrides no_proxy)
    --no-upstream-proxy      ignore the proxy environment variables
    --raw-bodies         keep bodies content-encoded
    --show-trust         print trust-store instructions again
-q, --quiet              don't echo access log lines to stdout
-v, --verbose            print connection errors
```

## Upstream proxy

roxy itself can connect to servers through another proxy. It reads the
environment the way curl does:

* `http_proxy`: proxy for plain HTTP/WS. Only lowercase: curl ignores
  `HTTP_PROXY` (a CGI server may set it from a request header), and so does roxy.
* `https_proxy` or `HTTPS_PROXY`: proxy for HTTPS/WSS (and other CONNECT tunnels).
* `all_proxy` or `ALL_PROXY`: used when the variable for the scheme is unset.
* `no_proxy` or `NO_PROXY`: comma-separated hosts to reach directly. `*`
  matches everything. A name matches itself and its subdomains (a leading dot
  is optional). IP addresses match exactly or by CIDR (`10.0.0.0/8`). Port
  numbers in entries are not supported.
* Lowercase names take precedence; empty values count as unset.

Proxy URLs: `[scheme://][user[:password]@]host[:port]`. Supported schemes:
`http` (the default), `https` (TLS to the proxy), `socks4`, `socks4a`, `socks5`
and `socks5h`. With `socks4` and `socks5`, roxy resolves host names itself;
with `socks4a` and `socks5h`, the proxy resolves them. The default port is
1080, or 443 for `https`, as in curl. Percent-encoded credentials are used for
`Proxy-Authorization: Basic` with HTTP proxies and for user name/password
authentication with SOCKS5.

Plain HTTP requests go to an HTTP proxy in absolute form. HTTPS, and WebSocket
upgrades, go through a `CONNECT` tunnel, with the TLS end to end between roxy
and the server. `.req.head` always records the request as the origin server
receives it, without `Proxy-Authorization`.

If a proxy variable points at roxy itself (for example when roxy is started
from a shell where its own `export http_proxy=...` lines were run), roxy
ignores it and prints a warning instead of looping. `--upstream-proxy`
replaces the variables. `--no-upstream-proxy` ignores them.

## Limitations

* roxy only speaks HTTP/1.1 to both sides (ALPN `http/1.1`). Clients that only
  support HTTP/2, such as gRPC, will not work.
* It is an explicit proxy (`HTTP_PROXY`/`HTTPS_PROXY`, `CONNECT`). It does not
  intercept traffic redirected with iptables/pf.
* CONNECT tunnels carrying neither TLS nor HTTP are passed through unchanged
  and only appear in `access.log`.
