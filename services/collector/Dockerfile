# SecurityOperationCenterFirst Log Collector image (runs in the customer's data center).
# Build context: repository root.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY services/collector/requirements.txt .
RUN pip install -r requirements.txt
COPY services/collector/collector.py .
RUN useradd --system --uid 10001 app && mkdir -p /var/spool/socfirst && chown app /var/spool/socfirst
USER 10001
# Unprivileged container: map host 514 -> 5514 (see docs/onboarding.md).
ENV SOCFIRST_UDP_PORT=5514 SOCFIRST_TCP_PORT=5514 SOCFIRST_TLS_PORT=6514 SOCFIRST_HTTP_PORT=8088
EXPOSE 5514/udp 5514/tcp 6514/tcp 8088/tcp
VOLUME ["/var/spool/socfirst"]
ENTRYPOINT ["python", "collector.py"]
CMD ["serve"]
