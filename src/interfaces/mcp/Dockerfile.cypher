FROM registry.docker.ir/python:3.13-slim

LABEL io.modelcontextprotocol.server.name="cyber-ai-mcp"
LABEL version="1.0.0"

WORKDIR /app

# Install Poetry
RUN python -m pip install --no-cache-dir --index-url https://archive.ito.gov.ir/mirror2/python/simple/ --timeout 120 --retries 5 poetry==2.5.1

# Poetry configuration
ENV POETRY_VIRTUALENVS_CREATE=false \
    POETRY_NO_INTERACTION=1

# Copy dependency files
COPY pyproject.toml poetry.lock ./

# Install dependencies
RUN poetry install --only main --no-root

# Copy source code
COPY src ./src
COPY README.md .

# Run the MCP server directly from the copied source tree
ENV PYTHONPATH=/app/src

# Neo4j / MCP configuration
ENV NEO4J_URI="bolt://neo4j:7687"
ENV NEO4J_USERNAME="neo4j"
ENV NEO4J_DATABASE="neo4j"
ENV NEO4J_NAMESPACE="mcp.cypher"
ENV NEO4J_TRANSPORT="http"
ENV NEO4J_MCP_SERVER_HOST="0.0.0.0"
ENV NEO4J_MCP_SERVER_PORT="8000"
ENV NEO4J_MCP_SERVER_PATH="/mcp/"
ENV NEO4J_MCP_SERVER_ALLOW_ORIGINS="*"
ENV NEO4J_MCP_SERVER_ALLOWED_HOSTS="localhost,172.21.5.32,127.0.0.1,185.130.79.32"

EXPOSE 8000

CMD ["python", "-m", "cyber_ai.mcp.server"]