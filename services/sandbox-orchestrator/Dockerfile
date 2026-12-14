# The image must also contain the OpenShell CLI and the orchestrator's gateway identity
# (OPENSHELL_GATEWAY / mTLS bundle / OIDC client credentials), mounted from secrets.
# Base pinned by digest; dependencies installed only from requirements.lock (infra/deps/lock.sh), hash-checked,
# wheels only. The service's own code is copied as source, so nothing is built or fetched outside the lock.
ARG BASE=python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
FROM ${BASE}
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.lock
COPY orchestrator ./orchestrator
CMD ["uvicorn","orchestrator.main:app","--host","0.0.0.0","--port","8083"]
