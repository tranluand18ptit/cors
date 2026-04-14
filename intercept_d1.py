# rewrite_cache.py
from mitmproxy import http
from mitmproxy import ctx
import re

# Adjust this pattern to the exact API(s) you want to cache
SAFE_CACHE_PATHS = [
    re.compile(r"/occ/v2/nitorinet/cms/pages"),
    re.compile(r"^/occ/v2/(?:.*)$")
    # re.compile(r"/occ/v2/nitorinet/products/search")  # example: product search
]

# Tunables
TTL_SECONDS = 300  # browser cache time (5 minutes)
# ALLOW_ORIGIN = "http://localhost:4200"  # your dev origin
ALLOW_ORIGIN = "https://localhost:4200"  # your dev origin

TARGET_HOST = "www-d1.test-nitori-net.jp"
REWRITE_REQUEST_ORIGIN = True
UPSTREAM_ORIGIN = f"https://{TARGET_HOST}"

def _is_safe_cache_path(path: str) -> bool:
    return any(pat.search(path) for pat in SAFE_CACHE_PATHS)

def _is_target(flow: http.HTTPFlow) -> bool:
    return flow.request.host == TARGET_HOST and _is_safe_cache_path(flow.request.path)

def _set_cors_headers(flow: http.HTTPFlow) -> None:
    flow.response.headers["Access-Control-Allow-Origin"] = ALLOW_ORIGIN
    flow.response.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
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

    # Some upstream stacks actively reject cross-site Origins; rewrite before forwarding.
    if REWRITE_REQUEST_ORIGIN and flow.request.method != "OPTIONS":
        flow.request.headers["Origin"] = UPSTREAM_ORIGIN
        flow.request.headers["Referer"] = f"{UPSTREAM_ORIGIN}/"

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