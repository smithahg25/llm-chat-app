FROM python:3.12-slim

WORKDIR /app

# Create non-root user and persistent data directory
RUN groupadd --system nexusai && useradd --system --gid nexusai nexusai \
    && mkdir -p /app/data \
    && chown -R nexusai:nexusai /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY app ./app

RUN chown -R nexusai:nexusai /app
USER nexusai

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

