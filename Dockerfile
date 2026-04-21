FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECUREPIPE_DB_URL=sqlite:////data/securepipe.db

# git is required for the history secret scanner
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home securepipe \
    && mkdir /data && chown securepipe /data

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY securepipe ./securepipe
RUN pip install --no-cache-dir .

USER securepipe
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3).status == 200 else 1)"

ENTRYPOINT ["securepipe"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
