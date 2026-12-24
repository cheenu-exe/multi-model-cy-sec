
# PARS backend image
# Security tools installed in-image; no Docker socket access.

FROM python:3.13-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /srv/pars

# Base system dependencies and available security tools
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates \
       curl \
       nmap \
       ffuf \
       dnsutils \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home pars \
    && mkdir -p /srv/pars/data /srv/pars/logs \
    && chown -R pars:pars /srv/pars

# Python dependencies
COPY requirements.txt ./requirements.txt

RUN pip install --no-cache-dir -r requirements.txt

# Application source
COPY --chown=pars:pars app ./app

# Non-root execution
USER pars

ENV API_HOST=0.0.0.0 \
    API_PORT=8000 \
    DATA_DIR=/srv/pars/data \
    LOG_DIR=/srv/pars/logs

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["python", "-m", "app.cli", "serve"]