FROM python:3.14-slim

COPY --from=ghcr.io/astral-sh/uv:0.12.21 /uv /uvx /bin/

ENV PYTHONUNBUFFERED=1 \
    UV_NO_PROGRESS=1 \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

COPY pyproject.toml uv.lock .python-version ./
COPY src ./src
RUN uv sync --frozen --no-dev

RUN useradd --create-home --uid 10001 keyholder \
    && mkdir -p /data \
    && chown keyholder:keyholder /data
USER keyholder

VOLUME ["/data"]
EXPOSE 8000

# Secrets arrive via the environment (RPV_API_TOKEN, RPV_ADMIN_TOKEN) and
# RPV_MASTER_KEY_FILE (e.g. a Docker secret at /run/secrets/rpv_master_key).
# Nothing secret is baked into the image.
CMD ["rpv-keyholder", "serve", "--state", "/data/state.bin", "--host", "0.0.0.0", "--port", "8000"]
