# rewrite_cache.py
from mitmproxy import http
from mitmproxy import ctx
import re

# Adjust this pattern to the exact API(s) you want to cache
SAFE_CACHE_PATHS = [
    re.compile(r"/occ/v2/nitorinet/cms/pages"),
    re.compile(r"^/occ/v2/(?:.*)$"),
    re.compile(r"^/authorizationserver(?:/.*)?$")
    # re.compile(r"/occ/v2/nitorinet/products/search")  # example: product search
]

# Tunables
TTL_SECONDS = 300  # browser cache time (5 minutes)
# Optional fallback if request has no Origin header
DEFAULT_ALLOW_ORIGIN = "https://localhost:4200"
ALLOWED_ORIGIN_RE = re.compile(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$")

REWRITE_REQUEST_ORIGIN = True
UPSTREAM_ORIGIN = "https://localhost"
PROXY_ORIGIN = "https://localhost:9003"

def _is_safe_cache_path(path: str) -> bool:
    return any(pat.search(path) for pat in SAFE_CACHE_PATHS)

def _is_target(flow: http.HTTPFlow) -> bool:
    # This script is dedicated to auth reverse-proxy traffic on port 9003.
    # Path filtering is enough and avoids host mismatches (localhost vs 127.0.0.1).
    return _is_safe_cache_path(flow.request.path)

def _resolve_allow_origin(flow: http.HTTPFlow) -> str:
    origin = flow.metadata.get("original_origin") or flow.request.headers.get("Origin", "")
    if origin and ALLOWED_ORIGIN_RE.match(origin):
        return origin
    return DEFAULT_ALLOW_ORIGIN

def _set_cors_headers(flow: http.HTTPFlow) -> None:
    flow.response.headers["Access-Control-Allow-Origin"] = _resolve_allow_origin(flow)
    flow.response.headers["Access-Control-Allow-Methods"] = flow.request.headers.get(
        "Access-Control-Request-Method",
        "GET, POST, OPTIONS"
    )
    flow.response.headers["Access-Control-Allow-Headers"] = flow.request.headers.get(
        "Access-Control-Request-Headers",
        "Accept, Content-Type, Authorization"
    )
    flow.response.headers["Access-Control-Allow-Credentials"] = "true"
    flow.response.headers["Access-Control-Max-Age"] = "600"
    flow.response.headers["Vary"] = "Origin"

def request(flow: http.HTTPFlow) -> None:
    if not _is_target(flow):
        return

    # Keep the browser Origin for proxy CORS response headers.
    flow.metadata["original_origin"] = flow.request.headers.get("Origin", "")

    ctx.log.info(
        f"[auth-cors][request] {flow.request.method} {flow.request.pretty_url} origin={flow.request.headers.get('Origin', '-') }"
    )

    # Some upstream stacks actively reject cross-site Origins; strip before forwarding.
    if REWRITE_REQUEST_ORIGIN and flow.request.method != "OPTIONS":
        if "Origin" in flow.request.headers:
            del flow.request.headers["Origin"]
        if "Referer" in flow.request.headers:
            del flow.request.headers["Referer"]

    # Handle CORS preflight early at proxy
    if flow.request.method == "OPTIONS":
        flow.response = http.Response.make(204, b"", {})
        _set_cors_headers(flow)

def response(flow: http.HTTPFlow) -> None:
    if not _is_target(flow):
        return

    if flow.response is None:
        return

    # Always add CORS headers for target flows
    _set_cors_headers(flow)

    # Keep redirect chains on the proxy origin so CORS headers continue to apply.
    location = flow.response.headers.get("Location")
    if location:
        flow.response.headers["Location"] = (
            location
            .replace("https://localhost:9002", PROXY_ORIGIN)
            .replace("http://localhost:9002", PROXY_ORIGIN)
            .replace("https://localhost", PROXY_ORIGIN)
        )
    ctx.log.info(
        f"[auth-cors][response] {flow.request.method} {flow.request.path} status={flow.response.status_code} "
        f"acao={flow.response.headers.get('Access-Control-Allow-Origin', '-') }"
    )

    # Cache tuning only for successful GET responses
    if flow.request.method != "GET" or flow.response.status_code != 200:
        return

    # --- Drop anti-cache headers coming from origin ---
    for h in ["cache-control", "pragma", "expires"]:
        if h in flow.response.headers:
            del flow.response.headers[h]

    # --- Add browser-cacheable policy ---
    # public -> allow shared caches
    flow.response.headers["Cache-Control"] = f"public, max-age={TTL_SECONDS}"

    # Keep ETag/Last-Modified if present (good for revalidation). If absent, you may add one:
    # import hashlib
    # etag = hashlib.md5(flow.response.content).hexdigest()
    # flow.response.headers["ETag"] = f"\"{etag}\""

    # Optional visibility in mitmproxy event log
    ctx.log.info(f"[cache-rewrite] {flow.request.path} -> Cache-Control: public, max-age={TTL_SECONDS}")