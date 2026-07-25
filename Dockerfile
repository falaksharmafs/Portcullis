# The deployed dashboard is read-only: it serves pre-recorded runs from runs/
# and never calls a model. That means the public site needs no API keys and
# cannot burn the author's free tier no matter how much traffic it gets.
FROM python:3.11-slim

WORKDIR /app

# Dependencies first so code changes don't invalidate the layer.
COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY corpus/ ./corpus/
COPY runs/ ./runs/

# Plain PYTHONPATH instead of `pip install -e .`: one less build step, no build
# backend needed in the image, and config.py derives its paths from the source
# location anyway (ROOT = /app), so corpus/ and runs/ resolve correctly.
ENV PYTHONPATH=/app/src

EXPOSE 8000

# Hosts inject $PORT; default to 8000 for plain `docker run`.
CMD ["sh", "-c", "uvicorn portcullis.dashboard.app:app --host 0.0.0.0 --port ${PORT:-8000}"]
