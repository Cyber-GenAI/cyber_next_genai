"""Entry point of the domain MCP server."""

import os

from starlette.requests import Request
from starlette.responses import JSONResponse

from .app import mcp

# Importing the module registers its tools and resources.
from .tools import neo4j_transformer  # noqa: F401


@mcp.custom_route("/health", methods=["GET"])
async def health(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok"})


def main() -> None:
    mcp.run(
        transport="streamable-http",
        host=os.getenv("MCP_HOST", "0.0.0.0"),
        port=int(os.getenv("MCP_PORT", "8001")),
        path=os.getenv("MCP_PATH", "/mcp/"),
    )


if __name__ == "__main__":
    main()