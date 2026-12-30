# Hardened, non-root Karak v5 Autonomous Security Patrol container
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --system --gid 10001 karak \
    && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/karak --create-home --shell /usr/sbin/nologin karak

WORKDIR /app

COPY pyproject.toml LICENSE README.md /app/
COPY karak /app/karak

RUN python3 -m pip install --no-cache-dir . \
    && mkdir -p /var/lib/karak/state /var/lib/karak/workspaces \
    && chown -R karak:karak /var/lib/karak /app \
    && chmod 0700 /var/lib/karak/state

USER karak:karak

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python3", "-I", "-B", "-m", "karak.cli", "status", "--state-dir", "/var/lib/karak/state", "--db", "/var/lib/karak/state/guard.sqlite", "--json"]

ENTRYPOINT ["python3", "-I", "-B", "-m", "karak.cli"]
CMD ["patrol", "--watch", "--interval", "5.0", "--state-dir", "/var/lib/karak/state", "--db", "/var/lib/karak/state/guard.sqlite", "--target", "/var/lib/karak/workspaces"]
