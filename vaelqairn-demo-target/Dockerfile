# Demo Bank in a container: serves the app on port 8800 with its database in /data.
# Configure it with environment variables (see docs/reference.md); .env is not copied into the image.
# Usually started with the workspace's compose.yaml; see ../vaelqairn-app/docs/operations/docker.md.

FROM ghcr.io/astral-sh/uv:0.14-python3.13-trixie-slim
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src/ src/
RUN uv sync --frozen --no-dev

RUN useradd --system --uid 10001 --home-dir /app demobank && mkdir /data && chown demobank /data
USER demobank
ENV PATH="/app/.venv/bin:$PATH" DATA_DIR=/data PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8800
# 0.0.0.0 inside the container only: compose publishes the port on the host's 127.0.0.1.
CMD ["demobank", "serve", "--host", "0.0.0.0", "--port", "8800", "--no-setup"]
