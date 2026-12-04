FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy

WORKDIR /app

RUN pip install --no-cache-dir "uv==0.12.5"

COPY pyproject.toml uv.lock README.md alembic.ini ./
RUN uv sync --frozen --no-dev

COPY voxguard_ai ./voxguard_ai
COPY migrations ./migrations

EXPOSE 8000

CMD ["sh", "-c", ".venv/bin/alembic upgrade head && .venv/bin/uvicorn voxguard_ai.main:app --host 0.0.0.0 --port 8000"]
