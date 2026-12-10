# Build context: repository root.
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

COPY services/pipeline/requirements.txt .
RUN pip install -r requirements.txt

COPY libs/socfirst_core ./socfirst_core
COPY services/pipeline/main.py .

RUN useradd --system --uid 10001 app
USER 10001
CMD ["python", "main.py"]
