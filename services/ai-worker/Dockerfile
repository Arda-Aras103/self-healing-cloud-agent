FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 appuser

WORKDIR /app

COPY services/ai-worker/requirements.txt ./requirements.txt
RUN pip install --upgrade pip \
    && pip install -r requirements.txt "ansible-core>=2.17,<2.19"

COPY services/ai-worker/*.py ./
COPY ansible ./ansible

RUN chown -R appuser:appuser /app
USER appuser

CMD ["python", "worker.py"]
