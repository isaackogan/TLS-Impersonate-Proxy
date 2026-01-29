# TLS Impersonate Proxy

[![ci](https://github.com/isaackogan/tls-impersonate-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/isaackogan/tls-impersonate-proxy/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/isaackogan/tls-impersonate-proxy)](https://github.com/isaackogan/tls-impersonate-proxy/releases/latest)
[![license](https://img.shields.io/github/license/isaackogan/tls-impersonate-proxy)](LICENSE)

TIP is an HTTP proxy that makes any client look like a real browser on the wire. Point your HTTP library at it, name the browser you want in `X-Tip-*` request headers, and the destination sees that browser's TLS ClientHello, HTTP/2 settings and header order. The response comes back as the destination sent it.

One network hop replaces a fingerprint library per language.

```
client ── request + X-Tip-* ──▶ TIP ── a browser's fingerprint ──▶ destination
client ◀── response, as sent ── TIP ◀───────────────────────────── destination
```

## Quick start

```sh
touch tip.yaml   # an empty file is a valid configuration
docker run -d --name tip -p 8080:8080 -v tip-ca:/var/lib/tip \
  -v "$PWD/tip.yaml:/etc/tip/tip.yaml:ro" ghcr.io/isaackogan/tls-impersonate-proxy:0.1.0

curl -s http://localhost:8080/ca.pem -o tip-ca.pem

curl -s --proxy http://localhost:8080 --cacert tip-ca.pem \
  -H "X-Tip-Browser: Chrome" -H "X-Tip-Os: Windows" https://tls.browserleaks.com/json
```

The last command prints the User-Agent, JA4 and HTTP/2 fingerprint the destination observed, which are Chrome's.

## Connection modes

| Mode | You send | TLS to TIP | CA needed | Use when |
|---|---|---|---|---|
| CA (preferred) | `https://…` | your client, trusting TIP's CA | yes | anywhere; URLs stay as they are |
| Plain | `http://…` plus `X-Tip-Scheme: https` | none | no | private networks where installing a CA is impractical |

In CA mode TIP terminates TLS with a certificate it signs, so your client must trust `/ca.pem`. Plain mode needs no CA, and sends the request, its headers and cookies to TIP in cleartext.

## Directives

Every name is a surf identifier and matching is case-insensitive: `X-TIP-HTTP2SETTINGS: HEADERTABLESIZE=65536; ENABLEPUSH=0` is accepted.

| Header | Value | Effect |
|---|---|---|
| `X-Tip-Browser` | `Chrome`, `Firefox`, `Edge`, `Random`, or a list such as `Chrome,Edge` | the full profile: TLS ClientHello, HTTP/2 and HTTP/3 SETTINGS, header set and order. A list is chosen from once per connection. Edge is Chromium's fingerprint with Edge's User-Agent and brands, on every OS but iOS |
| `X-Tip-Os` | `Windows`, `MacOS`, `Linux`, `Android`, `IOS`, `Random`, or a list such as `IOS,Android` | the OS the profile claims; a list is chosen from once per connection, among the OSes the browser supports |
| `X-Tip-Profile` | an `id` from `GET /profiles` | one exact identity: the browser, OS, User-Agent and client hints the catalogue lists for it; replaces `Browser`, `Os` and `Match` |
| `X-Tip-Match` | `true` | infer `Browser` and `Os` from your User-Agent when you name no browser yourself; a User-Agent TIP cannot place, such as Safari or curl, gets the configured default browser, or no impersonation without one |
| `X-Tip-Ja` | a surf JA preset such as `Chrome158`, `Firefox160`, `Safari`, `Randomized` | the TLS ClientHello alone |
| `X-Tip-Http2Settings` | `HeaderTableSize=65536; EnablePush=0; …` | HTTP/2 SETTINGS and flow control |
| `X-Tip-Http3Settings` | `QpackMaxTableCapacity=65536; Grease=true; …` | HTTP/3 SETTINGS, in the order written |
| `X-Tip-ForceHttp` | `1`, `2`, `3` | the protocol to use upstream |
| `X-Tip-Proxy` | `socks5://user:pass@host:1080`, `http://…` | the upstream proxy for this fingerprint |
| `X-Tip-Timeout` | `15s` | time to response headers; only shortens the configured ceiling |
| `X-Tip-Dns` | `1.1.1.1:53` | the resolver |
| `X-Tip-DnsOverTls` | `Cloudflare`, `Google`, `Quad9`, … or `name@host:853` | DNS over TLS |
| `X-Tip-InterfaceAddr` | an IP or interface name | the local address to dial from |
| `X-Tip-SecureTls` | `true` | verify the destination's certificate |
| `X-Tip-DisableKeepAlive` | `true` | one connection per request |
| `X-Tip-H2c` | `true` | HTTP/2 cleartext |
| `X-Tip-Scheme` | `https` | plain mode: TIP opens TLS to the destination |
| `X-Tip-Keep` | `Accept, User-Agent` | headers the profile must not overwrite |

<details>
<summary>Grammar, header ownership and inference</summary>

| Shape | Syntax | Parsed as |
|---|---|---|
| token | `Chrome` | case-insensitive |
| list | `IOS,Android` | HTTP list syntax |
| key-value | `Key=Value; Key=Value` | `Cookie` header syntax; a flag is `Key=true`, and `Key=false` is accepted and ignored |
| boolean | `true`, `false`, `1`, `0` | Go's `strconv.ParseBool` |
| duration | `15s`, `1m30s`, `500ms` | Go's `time.ParseDuration` |
| URL | absolute with scheme | `net/url` |

When `X-Tip-Browser` applies, the profile owns User-Agent, Accept, Accept-Encoding, Accept-Language, Upgrade-Insecure-Requests, Priority, the `Sec-Fetch-*` and `sec-ch-ua*` families, and on POST also Cache-Control and Pragma. Cookie, Authorization, Referer, Origin, Content-Type and everything else you send pass through unchanged.

`X-Tip-Match` first compares your User-Agent byte-for-byte against the strings surf's profiles emit; a match pins browser and OS. Otherwise `Firefox/` or `FxiOS/` selects Firefox and `Chrome/`, `CriOS/` or `Chromium/` selects Chrome, with the OS read from the platform token. Explicit `X-Tip-Browser` and `X-Tip-Os` always win, and a configured default browser is only the fallback for User-Agents TIP cannot place, so `defaults: {Browser: Chrome, Match: true}` gives every request a real fingerprint.

> [!TIP]
> `X-Tip-Keep: Accept, User-Agent` hands those headers back to you after the profile runs. With `X-Tip-Match: true` that gives your exact User-Agent a matching TLS and HTTP/2 fingerprint.

`GET /profiles` lists every identity TIP can take, with the exact User-Agent and client hints each one sends and a stable `id`. Pin one with `X-Tip-Profile` when something on your side, such as a request signature, is bound to the User-Agent that will go out. The listing's `revision` is also its `ETag`, and an id TIP no longer knows is a `418` naming the current revision in `X-Tip-Profiles-Revision`.

</details>

Every `X-Tip-*` header is removed before the request leaves TIP. Redirects and cookies stay your library's job; TIP returns the destination's `3xx` and `Set-Cookie` as they are. So do retries, with one exception: a connection that never came up is tried once more, the same way, because nothing has been sent yet. Everything after a request was sent is yours.

When the destination compresses with an encoding you did not offer, TIP decodes the body and the response arrives without `Content-Length` or `Content-Encoding`; `X-Tip-Keep: Accept-Encoding` gets you the origin's bytes and length as sent.

## Examples

<!-- example: ca-python-requests-basic.py -->
```python
# Chrome fingerprint through TIP in CA mode: the client trusts TIP's CA so https:// works unchanged.
# Run: curl -s http://localhost:8080/ca.pem -o tip-ca.pem && python3 ca-python-requests-basic.py
# Prints: the user agent, JA4 and HTTP/2 fingerprint the destination observed.
import requests

TIP = "http://localhost:8080"

r = requests.get(
    "https://tls.browserleaks.com/json",
    proxies={"http": TIP, "https": TIP},
    verify="tip-ca.pem",
    headers={"X-Tip-Browser": "Chrome", "X-Tip-Os": "Windows"},
)
body = r.json()
print(body["user_agent"])
print(body["ja4"], body["akamai_hash"])
```

<!-- example: plain-shell-curl-basic.sh -->
```sh
#!/bin/sh
# Chrome fingerprint through TIP with curl in plain mode.
# Run: sh plain-shell-curl-basic.sh
# Prints: the JSON the destination returned, including user_agent, ja4 and akamai_hash.
curl -s --proxy http://localhost:8080 \
  -H "X-Tip-Scheme: https" -H "X-Tip-Browser: Chrome" -H "X-Tip-Os: Windows" \
  http://tls.browserleaks.com/json
```

[docs/README.md](docs/README.md) has the same request for Python, Node, Go, Java, C#, Ruby, PHP, Rust and curl, in both modes, and the further cases: upstream proxies, kept headers, HTTP/2 settings, inference, error handling, proxy auth, WebSockets and HTTP/3. Each is one runnable file under [docs/examples](docs/examples).

## Configuration

```yaml
directives:
  defaults: {Browser: Chrome, Os: Random}
  deny: [Proxy, InterfaceAddr]
auth:
  users: {alice: secret}
```

One YAML file, every key optional, unknown keys rejected at startup. [tip.example.yaml](docs/tip.example.yaml) lists every key with its default and is the reference. `directives.proxy_hosts` restricts `X-Tip-Proxy` to listed hosts, and `directives.require_proxy` turns a request that would leave without an upstream proxy into a `418`, so nothing goes direct by accident.

Three keys under `upstream` decide how long TIP waits for a connection, as distinct from a response:

| Key | Default | Bounds |
|---|---|---|
| `connect_timeout` | `3s` | the upstream proxy: from dialing it to its answer to the CONNECT |
| `tls_handshake_timeout` | `3s` | a tunnel that is up, to an `https` destination: until its first byte comes through |
| `connect_retries` | `1` | how many more times a request is tried when no connection came up; `0` turns it off, `3` is the most |

Neither timeout touches a request once it has a connection: the wait for response headers is still `upstream.timeout` and `X-Tip-Timeout`. Without an upstream proxy the two are added together and bound the dial and TLS handshake as one.

## Observability

`/healthz` answers as long as the process runs; `/readyz` turns `503` the moment TIP starts draining, on both ports.

<details>
<summary>Metrics on the admin port, each collector switchable in <code>metrics.collectors</code></summary>

| Metric | Labels |
|---|---|
| `tip_requests_total`, `tip_requests_inflight` | `host`, `method`, `status`, `browser`, `route` |
| `tip_request_duration_seconds` | `host`, `route` |
| `tip_bandwidth_bytes_total` | `host`, `route`, `direction` |
| `tip_upstream_errors_total` | `host`, `kind` |
| `tip_validation_errors_total` | `directive` |
| `tip_clients_active`, `tip_client_builds_total`, `tip_client_evictions_total`, `tip_client_cache_hits_total`, `tip_client_cache_misses_total` | `browser`, `os` on builds |
| `tip_tunnels_total` | |
| `tip_proxy_connect_duration_seconds` | `result`: `answered`, `refused`, `timeout`, `failed` |
| `tip_connect_retries_total` | `outcome`: `recovered`, `failed` |
| `tip_responses_total` | `proto`: `h2`, `http/1.1`, `h3` |

`metrics.routes` names URL patterns such as `/room/:room_id/*` so `route` becomes a bounded label, and `capture: [room_id]` adds the parameter as a label of its own.

> [!CAUTION]
> Captured route labels create one time series per distinct value.

`clients.max`, 4096 by default, bounds the cache of surf clients, one per distinct fingerprint and proxy. An idle client is about 6 KiB; a warm HTTP/2 connection about 100 KiB, released 20 seconds after its last use. Size the cap to the distinct proxy URLs active within `clients.idle_ttl`. `tip_client_evictions_total` rising with `tip_client_builds_total` means the cap is too small and requests are paying a TLS handshake each.

</details>

<details>
<summary>Log fields, JSON on stdout</summary>

| Field | Meaning |
|---|---|
| `method`, `scheme`, `host`, `path`, `status` | the request as the client sent it and the status it received |
| `duration_ms`, `bytes_in`, `bytes_out` | from request parsed to body closed, and the bytes each way |
| `browser`, `os`, `route`, `client_key` | the resolved fingerprint, the matched route, and a hash of the cache key |
| `proto`, `attempts` | the protocol the destination was spoken to in, and how many times the request was tried |
| `connect_ms` | how long the upstream proxy took to answer the CONNECT; absent when the connection was already open |
| `headers` | at `debug`, the outbound header list in transmission order, with `logging.redact` applied |

</details>

## Errors

A request whose directives fail validation never reaches the destination:

```
HTTP/1.1 418 I'm a teapot
Content-Length: 0
X-Tip-Error-Count: 2
X-Tip-Error: Browser[0]: must be one of Chrome, Firefox, Edge, Random
X-Tip-Error: Timeout: must be a duration such as 15s or 500ms
```

An upstream failure is a `502`, or a `504` when it was a timeout, with one `X-Tip-Error` naming the kind: `dial`, `tls`, `timeout`, `proxy`, `proxy_rejected` or `read`. When the proxy named in `X-Tip-Proxy` refuses the CONNECT, `X-Tip-Proxy-Status` carries its raw status code, `X-Tip-Proxy-Error` the first line of its body, and its own headers are relayed, so a vendor's `407` and its error header reach you as the vendor sent them. A failure before the tunnel is up names its phase, `proxy-dial`, `proxy-tls` or `proxy-connect`; anything after it is the origin's. A proxy that does not answer the CONNECT within `connect_timeout` is a `504` in the `proxy-connect` phase. A failed connection is never answered by speaking a different protocol: HTTP/1.1 is used only when you force it, when the destination picks it, or when the destination asks for it.

Every response from the destination carries `X-Tip-Protocol`: `h2`, `http/1.1` or `h3`. A request that was tried more than once says so in `X-Tip-Attempts`, on the destination's response and on TIP's own error alike; an error after a retry describes the last attempt. A refusal a new tunnel could not change, such as a `407` from the proxy or a certificate that does not verify, is not retried.

TIP removes any `X-Tip-*` header an origin sends, so those headers are always TIP's own. Every response TIP generates also carries an RFC 9209 `Proxy-Status` entry named `tip`, with a typed `error`, the `next-hop` it was talking to and, for a refused CONNECT, the hop's code as `received-status`; an origin's own `Proxy-Status` passes through untouched, so the `X-Tip-*` headers are the ones to trust. Credentials never travel in any of this: the userinfo of any URL inside an error message, a hop's body line or a build failure is replaced with `***` before it reaches a header or the log. A missing or wrong credential for TIP itself is a `407`.

## License

MIT. Built on [surf](https://github.com/enetx/surf) for the fingerprint, [goproxy](https://github.com/elazarl/goproxy) for the proxy, [zog](https://github.com/Oudwins/zog) for validation and [prometheus/client_golang](https://github.com/prometheus/client_golang) for metrics.
