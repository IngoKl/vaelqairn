# Vaelqairn in a container: builds the web UI, then serves the app on port 8321 with its data in /data.
# Usually started with the workspace's compose.yaml; see docs/operations/docker.md.

FROM node:24-slim AS ui
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
# The practice targets the UI offers are the example files.
COPY examples/targets/ ../examples/targets/
# The Docs page is built from the documentation.
COPY docs/ ../docs/
# Writes the UI into ../src/vaelqairn/static, where the Python package serves it from.
RUN npm run build

FROM ghcr.io/astral-sh/uv:0.11-python3.13-trixie-slim
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE THIRD_PARTY_NOTICES.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src/ src/
COPY --from=ui /app/src/vaelqairn/static/ src/vaelqairn/static/
RUN uv sync --frozen --no-dev
COPY plugins/ plugins/
COPY examples/ examples/

RUN useradd --system --uid 10001 --home-dir /app vaelqairn && mkdir /data && chown vaelqairn /data
USER vaelqairn
ENV PATH="/app/.venv/bin:$PATH" VAELQAIRN_DATA_DIR=/data VAELQAIRN_PLUGINS_DIR=/app/plugins
VOLUME /data
EXPOSE 8321
# 0.0.0.0 inside the container only: compose publishes the port on the host's 127.0.0.1.
CMD ["vaelqairn", "serve", "--host", "0.0.0.0", "--port", "8321", "--no-browser", "--no-setup"]
