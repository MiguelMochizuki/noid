FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    NOID_HOST=0.0.0.0

WORKDIR /srv/noid
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install -e ".[postgres]"
COPY . .

RUN useradd --system --home /srv/noid noid && chown -R noid /srv/noid
USER noid

CMD ["sh", "scripts/docker-entrypoint.sh"]
