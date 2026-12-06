Cyber Next GenAI - Nginx configuration bundle

Files:
  nginx.conf
  snippets/proxy.conf
  snippets/down.conf

Install when using the root docker-compose.yml:
  /opt/cyber_next_genai/deploy/nginx/nginx.conf
  /opt/cyber_next_genai/deploy/nginx/snippets/proxy.conf
  /opt/cyber_next_genai/deploy/nginx/snippets/down.conf

The Nginx service volumes in the root compose should be:
  - ./deploy/nginx/nginx.conf:/etc/nginx/nginx.conf:ro
  - ./deploy/nginx/snippets:/etc/nginx/snippets:ro

If Nginx is started with deploy/nginx/docker-compose.yml, use paths relative
 to that compose file instead:
  - ./nginx.conf:/etc/nginx/nginx.conf:ro
  - ./snippets:/etc/nginx/snippets:ro

Routing notes:
- Main domain API paths (/v1, /guardrails, /pii, /gw/health and default /)
  go to APISIX at apisix:9080.
- /auth/ goes to Keycloak at keycloak:8080; /auth is preserved.
- /mcp/ and /mcp-cypher/ go through APISIX to retain APISIX OIDC enforcement.
- Bifrost UI: bifrost.iranbranch.ir -> bifrost:8080.
- neo4j-bolt.iranbranch.ir continues using the existing neo4j:7687 upstream.
- Nginx upstream 'resolve' requires Nginx OSS 1.27.3 or newer.