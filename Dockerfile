# AttackRAG target API. Ollama runs outside this container (natively on the host, or the
# optional `ollama` service in docker-compose.yml); corpus and models are mounted read-only.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    ATTACKRAG_MODEL_DIR=/models \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1

WORKDIR /app

# CPU-only torch first, so the [ml] extra does not pull the CUDA build (~2 GB).
RUN pip install torch --index-url https://download.pytorch.org/whl/cpu

COPY pyproject.toml README.md ./
COPY target ./target
COPY defenses ./defenses
COPY app ./app
COPY eval ./eval
COPY redteam ./redteam
COPY scripts ./scripts
RUN pip install ".[ml]"

RUN useradd --create-home --uid 10001 attackrag && mkdir -p /app/.cache && chown attackrag /app/.cache
USER attackrag

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=600s \
  CMD python -c "import sys, urllib.request; sys.exit(0 if b'\"ok\"' in urllib.request.urlopen('http://127.0.0.1:8000/health').read() else 1)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
