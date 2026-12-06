ARG PY_IMAGE=registry.docker.ir/python:3.12-slim
FROM ${PY_IMAGE}

ARG NEMO_VERSION=0.25.0
ARG PIP_INDEX_URL=https://archive.ito.gov.ir/mirror2/python/simple/
ENV PIP_INDEX_URL=${PIP_INDEX_URL} \
    PIP_NO_CACHE_DIR=1 \
    PYTHONUNBUFFERED=1

# annoy (a NeMo dependency) compiles C++; curl is used by the healthcheck
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential curl \
 && rm -rf /var/lib/apt/lists/*

RUN pip install \
    "nemoguardrails==${NEMO_VERSION}" \
    langchain-openai \
    langchain-ollama \
    langgraph \
    "langchain[mcp]" \
    langgraph-checkpoint-sqlite \
    httpx \
 && useradd --system --uid 10001 --create-home nemo
WORKDIR /app
USER nemo
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=5 \
  CMD curl -fs http://127.0.0.1:8000/v1/rails/configs >/dev/null || exit 1

# configs/<id>/config.yml are loaded in multi-config mode; request picks one via "config_id"
CMD ["sh", "-c", "exec nemoguardrails server --config /app/configs --port 8000 --default-config-id ${NEMO_DEFAULT_CONFIG:-ollama}"]
