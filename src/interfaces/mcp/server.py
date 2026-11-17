from archives.cyber_mcp_Servers.app import mcp

# Register MCP tools/resources.
from cyber_ai.mcp.tools import neo4j_transformer  # noqa: F401


@mcp.custom_route("/health", methods=["GET"])
async def health(request):
    return {"status": "ok"}


def main():
    mcp.run(
        transport="streamable-http",
        host="0.0.0.0",
        port=8000,
    )


if __name__ == "__main__":
    main()
