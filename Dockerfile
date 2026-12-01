# Portcullis dashboard image. Read-only by design: it serves pre-recorded results
# from runs/ and runs_oracle/, needs no API keys, and cannot spend anyone's LLM quota.
#
#   docker build -t portcullis .
#   docker run --rm -p 8000:8000 portcullis
#
# NOTE: this Dockerfile has not been built in the environment that produced it (no
# Docker daemon was available). CI builds it on every push - see .github/workflows/ci.yml.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependencies first, pinned, so code changes don't invalidate this layer.
COPY requirements.txt constraints.txt ./
RUN pip install -r requirements.txt -c constraints.txt

COPY src/ ./src/
COPY corpus/ ./corpus/
COPY runs/ ./runs/
COPY runs_oracle/ ./runs_oracle/
COPY scripts/ ./scripts/
COPY pyproject.toml README.md LICENSE ./

# config.py derives corpus/ and runs/ from the source location (ROOT=/app).
ENV PYTHONPATH=/app/src \
    PORTCULLIS_CACHE=0

# Unprivileged user; nothing in the image is writable by it except /tmp.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin portcullis
USER 10001

EXPOSE 8000

# Python stdlib only - no curl needed in the image.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os,urllib.request as u; u.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",\"8000\")}/health', timeout=4)"

# Hosts inject $PORT; default 8000. Exec form via sh so the signal reaches uvicorn.
CMD ["sh", "-c", "exec uvicorn portcullis.dashboard.app:app --host 0.0.0.0 --port ${PORT:-8000} --no-server-header"]
