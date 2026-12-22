# roxy

A logging HTTP(S)/WS(S) proxy. It decrypts HTTPS and WSS using its own CA
and records every exchange to disk.

```sh
cargo build --release
./target/release/roxy                 # listens on 127.0.0.1:8080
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
    0001_<host>_<port>_<path>.req.head            request line + headers (as sent upstream)
    0001_<host>_<port>_<path>.req.body            request body
    0001_<host>_<port>_<path>.res.head            response status + headers (exact bytes, incl. 1xx)
    0001_<host>_<port>_<path>.res.body            response body
```

* `<path>` is the request path + query. Every character outside `[A-Za-z0-9._]`
  becomes `-`, and it is cut to `--max-path-len` (default 200). If needed it is
  cut further so the file name stays within the usual 255-byte filesystem limit.
* Body files are only created when there is a body. Chunked framing is removed,
  and `gzip`/`deflate`/`br` content encoding is decoded unless `--raw-bodies` is set.
* For WebSockets, `.req.body` holds client→server messages and `.res.body` holds
  server→client messages. Each message has a timestamp and its type. Binary
  messages are shown as a hexdump. `permessage-deflate` is decompressed.
* Sequence numbers are counted per client IP within a session.

## Options

```
-l, --listen <IP>        listen address (default 127.0.0.1)
-p, --port <PORT>        default 8080
    --config-dir <DIR>   default ./config
    --log-dir <DIR>      default ./log
    --max-path-len <N>   default 200
-k, --insecure           don't verify upstream certificates
    --raw-bodies         keep bodies content-encoded
    --show-trust         print trust-store instructions again
-q, --quiet              don't echo access log lines to stdout
-v, --verbose            print connection errors
```

## Limitations

* roxy only speaks HTTP/1.1 to both sides (ALPN `http/1.1`). Clients that only
  support HTTP/2, such as gRPC, will not work.
* It is an explicit proxy (`HTTP_PROXY`/`HTTPS_PROXY`, `CONNECT`). It does not
  intercept traffic redirected with iptables/pf.
* CONNECT tunnels carrying neither TLS nor HTTP are passed through unchanged
  and only appear in `access.log`.
