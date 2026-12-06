FROM registry.docker.ir/python:3.12-slim

LABEL io.modelcontextprotocol.server.name="cyber-ai-mcp"
LABEL version="1.0.0"

RUN pip install --no-cache-dir \
    --index-url https://archive.ito.gov.ir/mirror2/python/simple/ \
    --timeout 120 --retries 5 \
    mcp-neo4j-cypher

ENV PYTHONUNBUFFERED=1 \
    NEO4J_URI="bolt://neo4j:7687" \
    NEO4J_USERNAME="neo4j" \
    NEO4J_DATABASE="neo4j" \
    NEO4J_NAMESPACE="cypher" \
    NEO4J_TRANSPORT="http" \
    NEO4J_MCP_SERVER_HOST="0.0.0.0" \
    NEO4J_MCP_SERVER_PORT="8000" \
    NEO4J_MCP_SERVER_PATH="/mcp/" \
    NEO4J_MCP_SERVER_ALLOWED_HOSTS="localhost,127.0.0.1,mcp_cypher,mcp-cypher,172.21.5.32" \
    NEO4J_READ_ONLY="true"

RUN useradd --system --create-home app
USER app

EXPOSE 8000

CMD ["mcp-neo4j-cypher"]