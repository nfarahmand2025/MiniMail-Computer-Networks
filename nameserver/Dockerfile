FROM python:3.11-slim

WORKDIR /app
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1

COPY common/ /app/common/
COPY nameserver/ /app/nameserver/
COPY zones.txt /app/zones.txt

EXPOSE 53/udp
CMD ["python", "-m", "nameserver.dns_server"]
