# Build context: repository root.
# Stage 1: analyst web app (static assets)
FROM node:22-slim AS web
WORKDIR /web
COPY services/portal/web/package.json services/portal/web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY services/portal/web/ ./
RUN npm run typecheck && npm run build

# Stage 2: API + static files
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 WEB_DIR=/app/web
WORKDIR /app
COPY services/portal/api/requirements.txt .
RUN pip install -r requirements.txt
COPY libs/socfirst_core ./socfirst_core
COPY services/portal/api/app ./app
COPY --from=web /web/dist ./web

RUN useradd --system --uid 10001 app
USER 10001
EXPOSE 8080
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header", "--timeout-graceful-shutdown", "8"]
