FROM python:3.11-slim

WORKDIR /app
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1

# iproute2 (tc/ip), tcpdump, procps (pkill), and dnsutils (dig) for Parts 2 & 4
RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    tcpdump \
    procps \
    dnsutils \
    && rm -rf /var/lib/apt/lists/*

COPY common/ /app/common/
COPY mailserver/ /app/mailserver/

RUN mkdir -p /data
EXPOSE 2525/tcp
CMD ["python", "-m", "mailserver.server"]
