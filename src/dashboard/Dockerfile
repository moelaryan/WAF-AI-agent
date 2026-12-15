FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY dashboard/requirements.txt .
RUN pip install -r requirements.txt

# Shared scanner and prioritization package from the agent.
COPY well-architected-agent/waf ./waf
COPY dashboard/app.py dashboard/agent_client.py dashboard/render.py ./
COPY dashboard/static ./static

RUN useradd --uid 10001 --no-create-home app && chown -R app /app
USER 10001

EXPOSE 8000
# The same image runs the scheduled scan job with: python -m waf.cli scan
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
