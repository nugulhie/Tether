# Build context is services/ (see infra/docker-compose.yml) so the shared
# policy compiler is copied in alongside the API (python -m policy_compiler.bundle runs from /app).
# Base pinned by digest; dependencies installed only from requirements.lock (infra/deps/lock.sh), hash-checked,
# wheels only. The service's own code is copied as source, so nothing is built or fetched outside the lock.
ARG BASE=python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
FROM ${BASE}
WORKDIR /app
COPY policy-api/requirements.lock .
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.lock
COPY policy-compiler/policy_compiler ./policy_compiler
COPY policy-api/app ./app
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8080"]
