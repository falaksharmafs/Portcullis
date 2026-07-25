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
RUN pip install --no-cache-dir --no-deps -e .

EXPOSE 8000

# Hosts inject $PORT; default to 8000 for plain `docker run`.
CMD ["sh", "-c", "uvicorn portcullis.dashboard.app:app --host 0.0.0.0 --port ${PORT:-8000}"]
