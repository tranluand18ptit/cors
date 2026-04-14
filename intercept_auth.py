# rewrite_cache.py
from mitmproxy import http
from mitmproxy import ctx
from urllib.parse import urlparse, urlunparse
import re

# ===== Configuration =====

# Paths to intercept and process (adjust for your API)
SAFE_CACHE_PATHS = [
    re.compile(r"^/occ/v2/nitorinet/cms/pages"),
    re.compile(r"^/occ/v2/.*$"),
    re.compile(r"^/authorizationserver(?:/.*)?$"),  # Auth server endpoints
]

# Cache TTL for browser (seconds)
TTL_SECONDS = 300  # 5 minutes

# CORS: Fallback origin if request has none
DEFAULT_ALLOW_ORIGIN = "https://localhost:4200"
ALLOWED_ORIGIN_RE = re.compile(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$")

# Proxy rewrites
REWRITE_REQUEST_ORIGIN = True  # Strip Origin before forwarding to upstream
UPSTREAM_ORIGIN = "https://localhost:9002"  # Backend server
PROXY_ORIGIN = "https://localhost:9003"     # Your mitmproxy listener

# ===== Helpers =====

def _is_safe_cache_path(path: str) -> bool:
    """Check if path matches any of our target patterns."""
    return any(pat.search(path) for pat in SAFE_CACHE_PATHS)

def _is_target(flow: http.HTTPFlow) -> bool:
    """Determine if this flow should be processed by this script."""
    return _is_safe_cache_path(flow.request.path)

def _resolve_allow_origin(flow: http.HTTPFlow) -> str:
    """Resolve the appropriate Access-Control-Allow-Origin value."""
    origin = flow.metadata.get("original_origin") or flow.request.headers.get("Origin", "")
    if origin and ALLOWED_ORIGIN_RE.match(origin):
        return origin
    return DEFAULT_ALLOW_ORIGIN

def _set_cors_headers(flow: http.HTTPFlow) -> None:
    """Apply CORS headers to the response."""
    allow_origin = _resolve_allow_origin(flow)
    
    flow.response.headers["Access-Control-Allow-Origin"] = allow_origin
    flow.response.headers["Access-Control-Allow-Methods"] = flow.request.headers.get(
        "Access-Control-Request-Method",
        "GET, POST, OPTIONS, PUT, DELETE, PATCH"
    )
    flow.response.headers["Access-Control-Allow-Headers"] = flow.request.headers.get(
        "Access-Control-Request-Headers",
        "Accept, Content-Type, Authorization, X-Requested-With, X-CSRF-Token, X-XSRF-Token"
    )
    flow.response.headers["Access-Control-Allow-Credentials"] = "true"
    flow.response.headers["Access-Control-Max-Age"] = "600"
    flow.response.headers["Vary"] = "Origin"

def _rewrite_location_header(location: str, from_origin: str, to_origin: str) -> str:
    """
    Robustly rewrite Location header to point to proxy instead of upstream.
    Handles: protocols, ports, localhost variants, query strings, fragments.
    """
    if not location:
        return location
    
    # If already pointing to proxy, no rewrite needed
    if location.startswith(to_origin):
        return location
    
    # If relative path, prepend proxy origin
    if location.startswith("/"):
        return f"{to_origin}{location}"
    
    try:
        # Parse the original Location URL
        parsed = urlparse(location)
        
        # Patterns to match upstream origin variants
        upstream_patterns = [
            re.compile(r"^https?://localhost:9002$", re.I),
            re.compile(r"^https?://127\.0\.0\.1:9002$", re.I),
            re.compile(r"^https?://\[::1\]:9002$", re.I),
            re.compile(r"^https?://localhost$", re.I),  # No port = default 443/80
        ]
        
        # Check if host:port matches upstream
        upstream_host = f"{parsed.hostname}:{parsed.port}" if parsed.port else parsed.hostname
        if any(pat.match(f"{parsed.scheme}://{upstream_host}") for pat in upstream_patterns):
            # Rebuild URL with proxy origin
            proxy_parsed = urlparse(to_origin)
            new_url = urlunparse((
                proxy_parsed.scheme,  # http/https from proxy config
                proxy_parsed.netloc,  # localhost:9003
                parsed.path,
                parsed.params,
                parsed.query,         # Preserve query string
                parsed.fragment       # Preserve fragment
            ))
            ctx.log.debug(f"[location-rewrite] {location} -> {new_url}")
            return new_url
        
        # If no match, return original (may be external redirect)
        ctx.log.debug(f"[location-skip] No rewrite for: {location}")
        return location
        
    except Exception as e:
        ctx.log.error(f"[location-rewrite-error] Failed to parse '{location}': {e}")
        return location  # Fallback: return original to avoid breaking redirect

# ===== Mitmproxy Hooks =====

def request(flow: http.HTTPFlow) -> None:
    """Process outgoing request from browser to proxy."""
    if not _is_target(flow):
        return

    # Store original Origin for CORS response headers
    flow.metadata["original_origin"] = flow.request.headers.get("Origin", "")

    ctx.log.info(
        f"[auth-cors][request] {flow.request.method} {flow.request.pretty_url} "
        f"origin={flow.request.headers.get('Origin', '-')}"
    )

    # Strip Origin/Referer before forwarding to upstream (avoid upstream CORS rejection)
    if REWRITE_REQUEST_ORIGIN and flow.request.method != "OPTIONS":
        for hdr in ["Origin", "Referer"]:
            if hdr in flow.request.headers:
                ctx.log.debug(f"[request] Stripped header: {hdr}")
                del flow.request.headers[hdr]

    # Handle CORS preflight at proxy level (don't forward to upstream)
    if flow.request.method == "OPTIONS":
        ctx.log.info(f"[preflight] Handling OPTIONS for {flow.request.path}")
        flow.response = http.Response.make(204, b"", {})
        _set_cors_headers(flow)
        return  # Stop further processing

def response(flow: http.HTTPFlow) -> None:
    """Process incoming response from upstream to browser."""
    if not _is_target(flow):
        return

    if flow.response is None:
        ctx.log.warning(f"[response] No response object for {flow.request.path}")
        return

    # Always apply CORS headers (including for redirects 3xx)
    _set_cors_headers(flow)

    # ===== CRITICAL: Rewrite Location header for redirects =====
    location = flow.response.headers.get("Location")
    if location and flow.response.status_code in (301, 302, 303, 307, 308):
        original_location = location
        flow.response.headers["Location"] = _rewrite_location_header(
            location, 
            from_origin=UPSTREAM_ORIGIN, 
            to_origin=PROXY_ORIGIN
        )
        ctx.log.info(
            f"[redirect] {flow.response.status_code} Location: "
            f"{original_location} -> {flow.response.headers['Location']}"
        )

    ctx.log.info(
        f"[auth-cors][response] {flow.request.method} {flow.request.path} "
        f"status={flow.response.status_code} "
        f"acao={flow.response.headers.get('Access-Control-Allow-Origin', '-')}"
    )

    # ===== Cache headers: only for successful GET requests =====
    if flow.request.method != "GET" or flow.response.status_code != 200:
        return

    # Remove upstream anti-cache headers
    for h in ["cache-control", "pragma", "expires", "set-cookie"]:
        if h in flow.response.headers:
            ctx.log.debug(f"[cache] Removed header: {h}")
            del flow.response.headers[h]

    # Add browser-cacheable policy
    flow.response.headers["Cache-Control"] = f"public, max-age={TTL_SECONDS}, must-revalidate"
    
    # Preserve ETag/Last-Modified if present (for conditional requests)
    # Optionally generate ETag if missing:
    # if "etag" not in flow.response.headers and flow.response.content:
    #     import hashlib
    #     etag = hashlib.md5(flow.response.content).hexdigest()
    #     flow.response.headers["ETag"] = f'"{etag}"'

    ctx.log.info(f"[cache-rewrite] {flow.request.path} -> Cache-Control: public, max-age={TTL_SECONDS}")