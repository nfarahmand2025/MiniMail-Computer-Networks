FROM python:3.11-slim

WORKDIR /app
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1

COPY common/ /app/common/
COPY client/ /app/client/
COPY tests/ /app/tests/

CMD ["python", "-m", "client.cli", "--host", "10.0.0.2", "--port", "2525"]
