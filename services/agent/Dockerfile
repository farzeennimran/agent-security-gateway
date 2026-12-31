FROM python:3.13.18-slim AS build
WORKDIR /build
COPY services/agent/requirements.txt .
RUN python -m venv --without-pip /venv \
    && pip --python /venv/bin/python install --no-cache-dir --require-hashes -r requirements.txt

FROM python:3.13.18-slim
# pip is not needed at run time, and its bundled libraries only add vulnerabilities.
RUN pip uninstall --yes --quiet --root-user-action=ignore pip \
    && useradd --system --uid 10001 --no-create-home app
COPY --from=build /venv /venv
WORKDIR /srv
COPY services/agent/*.py ./
COPY services/agent/static ./static
COPY config/prompts ./prompts
ENV PATH=/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOST=0.0.0.0 PORT=8000 PROMPT_FILE=/srv/prompts/helpdesk.v1.md
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=5s --start-period=60s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"]
CMD ["uvicorn", "web:app", "--host", "0.0.0.0", "--port", "8000"]
