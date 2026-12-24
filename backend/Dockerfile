# PromptWall backend: FastAPI security engine, analysis API and OpenAI-compatible proxy.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# The exact versions the tests ran with (requirements.txt only says what is needed).
COPY requirements.lock .
RUN pip install --require-hashes -r requirements.lock

# The multilingual semantic model (~240 MB, Apache-2.0) is baked into the image, so a running
# container never downloads anything and prompts never leave it.
ARG SEMANTIC_MODEL=sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2
RUN python -c "import sys; from fastembed import TextEmbedding; m = TextEmbedding(sys.argv[1], cache_dir='/app/models'); print(len(list(m.embed(['ok']))[0]), 'dims')" "$SEMANTIC_MODEL"

# Application code and the curated datasets ship inside the image (read-only at runtime).
COPY app ./app
COPY data ./data

# Runtime state (SQLite audit log, policy, learned patterns) lives on a volume at /data.
RUN useradd --system --uid 10001 --home /app promptwall \
    && mkdir -p /data \
    && chown promptwall /data \
    && chown -R promptwall /app/models

# Our trained intent model (~300 MB) is baked in when backend/models/intent-v3 exists at build time.
# It is not in git: without it the image still builds and works, only without this layer. COPY would
# fail on the missing folder. It comes after the chown above, which would store the files twice.
RUN --mount=type=bind,target=/context \
    if [ -d /context/models/intent-v3 ]; then cp -r /context/models/intent-v3 /app/models/ && chmod -R a+rX /app/models/intent-v3; \
    else echo "backend/models/intent-v3 not found: building without the trained intent model"; fi
USER promptwall

ENV DATABASE_PATH=/data/promptwall.db \
    LEARNED_PATTERNS_FILE=/data/learned_patterns.jsonl \
    SEMANTIC_MODEL_DIR=/app/models \
    SEMANTIC_ALLOW_DOWNLOAD=false \
    HOST=0.0.0.0 \
    PORT=8000

VOLUME ["/data"]
EXPOSE 8000

# start-period covers loading the semantic model (a few seconds) before the first request.
HEALTHCHECK --interval=15s --timeout=3s --start-period=120s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"

# The commit this image was built from, shown in /health. Last, because it changes with every build.
ARG APP_COMMIT=""
ENV APP_COMMIT=$APP_COMMIT

# --proxy-headers: trust X-Forwarded-* from the console's nginx in front of it.
CMD ["sh", "-c", "exec uvicorn app.main:app --host \"$HOST\" --port \"$PORT\" --proxy-headers --forwarded-allow-ips='*'"]
