FROM cgr.dev/chainguard/python:latest-dev AS builder

WORKDIR /app
RUN python -m venv /home/nonroot/venv
ENV PATH="/home/nonroot/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && (pip uninstall -y pip setuptools wheel || true)

FROM cgr.dev/chainguard/python:latest

WORKDIR /app
ENV PATH="/home/nonroot/venv/bin:$PATH"

COPY --from=builder --chown=65532:65532 /home/nonroot/venv /home/nonroot/venv
COPY --chown=65532:65532 app ./app

USER 65532:65532
EXPOSE 8000
ENTRYPOINT ["/home/nonroot/venv/bin/python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
