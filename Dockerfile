FROM python:3.12-slim

LABEL org.opencontainers.image.title="reconic" \
      org.opencontainers.image.description="Stealth-first attack surface intelligence toolkit" \
      org.opencontainers.image.source="https://github.com/fkkarakurt/reconic"

WORKDIR /app
COPY . /app

RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 recon

USER recon
WORKDIR /home/recon

ENTRYPOINT ["reconic"]
CMD ["--help"]
