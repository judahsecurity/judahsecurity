# Stdio MCP server image for the live container tests (PROWL_LIVE_DOCKER=1).
#   docker build -t prowl-test-mcp-echo:latest backend/tests/fixtures/mcp_stdio_echo
ARG PYTHON_IMAGE=python:3.11-slim
FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir mcp==2.3.0
COPY server.py /app/server.py
CMD ["python", "-I", "/app/server.py"]
