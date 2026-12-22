FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements-api.txt .
RUN pip install --no-cache-dir -r requirements-api.txt

COPY . .

RUN useradd --create-home trustnet && chown -R trustnet /app
USER trustnet

# Most hosts (Render, Railway, Cloud Run, Fly.io) set $PORT.
ENV PORT=8000
EXPOSE 8000

CMD ["sh", "-c", "uvicorn api.server:app --host 0.0.0.0 --port ${PORT} --workers 1"]
