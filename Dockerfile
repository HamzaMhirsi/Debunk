FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DEBUNK_HOME=/data
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir ".[anthropic]" \
 && useradd --create-home --uid 10001 debunk \
 && mkdir -p /data /workspace && chown debunk /data
USER debunk
VOLUME ["/data"]
EXPOSE 7878
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request as u; u.urlopen(u.Request('http://127.0.0.1:7878/api/stats', headers={'Host': 'localhost'}))" || exit 1
# Inside the container we must listen on all interfaces; compose publishes it on 127.0.0.1 only.
CMD ["debunk", "serve", "--host", "0.0.0.0", "--port", "7878"]
