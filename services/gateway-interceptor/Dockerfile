# Base pinned by digest; dependencies installed only from requirements.lock (infra/deps/lock.sh), hash-checked,
# wheels only. The service's own code is copied as source, so nothing is built or fetched outside the lock.
ARG BASE=python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
FROM ${BASE}
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.lock
COPY proto ./proto
COPY interceptor ./interceptor
# Generate stubs with the same protobuf runtime that serves them.
RUN mkdir -p interceptor/gen && python -m grpc_tools.protoc -Iproto --python_out=interceptor/gen --grpc_python_out=interceptor/gen proto/*.proto
# Company provider profiles are mounted at /profiles (openshell/profiles in this repository).
CMD ["python","-m","interceptor.server"]
