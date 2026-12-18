FROM python:3.13-slim-trixie

# trixie ships OpenSSL 3.5, which the TLS scanner needs to probe X25519MLKEM768.
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/* && openssl version

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --uid 10001 --create-home qready

USER qready
ENV QREADY_MODE=api PYTHONUNBUFFERED=1
EXPOSE 8104
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8104/healthz')"
CMD ["uvicorn", "qready.api:app", "--host", "0.0.0.0", "--port", "8104", "--proxy-headers"]
