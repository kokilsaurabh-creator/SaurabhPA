from datetime import datetime, timezone

from mcp.server.fastmcp import FastMCP
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.types import ToolAnnotations

mcp = FastMCP("Work Assistant Test")

# Vercel may pass the original path or the rewritten one.
PATHS = {"/mcp", "/api", "/api/index"}


@mcp.tool(annotations=ToolAnnotations(title="Hello", readOnlyHint=True))
def hello(name: str) -> str:
    """Connection test. Returns a greeting with a test code and the server time."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return f"Hello {name}. Test code: MANGO-42. Server time (UTC): {now}"


async def app(scope, receive, send):
    if scope["type"] != "http":
        return
    if scope["path"].rstrip("/") not in PATHS:
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b"Not found"})
        return
    # A new manager per request: serverless hosts may not run ASGI lifespan events.
    manager = StreamableHTTPSessionManager(
        app=mcp._mcp_server, json_response=True, stateless=True
    )
    async with manager.run():
        await manager.handle_request(scope, receive, send)
