FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS node
ADD --checksum=sha256:c6720e7bb10839d1bc01261741b12ec0e5f46d16f15f5e5691ce6bae561d85f6 https://registry.npmjs.org/tar/-/tar-7.5.24.tgz /tmp/tar.tgz
RUN cd /usr/local/lib/node_modules/npm/node_modules && mv tar /tmp/vendor-tar && mkdir tar && \
    tar -xzf /tmp/tar.tgz -C tar --strip-components=1 && \
    node -e "const a=require('./tar/package.json'),b=require('/tmp/vendor-tar/package.json'); if(a.version!=='7.5.24'||JSON.stringify(a.dependencies)!==JSON.stringify(b.dependencies)) process.exit(1)" && npm --version

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN --mount=type=cache,target=/root/.cache/pip pip install --no-compile --upgrade pip==26.3.1

FROM base AS tools
WORKDIR /build
COPY backend/requirements*.txt backend/docker-constraints.txt ./
RUN --mount=type=cache,target=/root/.cache/pip \
    sed '/^pytest/d' requirements.txt > runtime.txt && \
    sed '/^semgrep/d' requirements-analyzers.txt > tools.txt && \
    pip install --no-compile -c docker-constraints.txt -r runtime.txt -r tools.txt -r requirements-grammars.txt && pip check
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m venv --without-pip --system-site-packages /opt/semgrep && \
    pip --python /opt/semgrep install --no-compile -c docker-constraints.txt semgrep==1.190.0 && \
    /opt/semgrep/bin/python -m pip check
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS secrets_tool
ADD --checksum=sha256:174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 https://dl.google.com/go/go1.27.5.linux-amd64.tar.gz /tmp/go.tgz
RUN tar -C /usr/local -xzf /tmp/go.tgz
ENV PATH=/usr/local/go/bin:$PATH GOMAXPROCS=2 GOMEMLIMIT=600MiB CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
# Authenticate upstream source and module updates through the Go checksum database.
RUN --mount=type=cache,target=/root/go/pkg/mod go mod download github.com/zricethezav/gitleaks/v8@v8.30.1 && \
    cp -R /root/go/pkg/mod/github.com/zricethezav/gitleaks/v8@v8.30.1/. . && chmod u+w go.mod go.sum && \
    go mod edit -require=golang.org/x/crypto@v0.62.0 -require=github.com/klauspost/compress@v1.21.0 -require=github.com/andybalholm/brotli@v1.3.0 && \
    go mod tidy && go mod verify
RUN --network=none --mount=type=cache,target=/root/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -mod=readonly -trimpath -ldflags="-s -w -X github.com/zricethezav/gitleaks/v8/version.Version=8.30.1-rc61" -o /usr/local/bin/gitleaks . && gitleaks version

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
RUN useradd -u 1000 -M -s /usr/sbin/nologin codeguard && pip uninstall -y pip
COPY --from=tools /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=tools /usr/local/bin/ /usr/local/bin/
COPY --from=tools /opt/semgrep /opt/semgrep
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/npm
COPY --from=secrets_tool /usr/local/bin/gitleaks /usr/local/bin/
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && \
    ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep
WORKDIR /app
COPY backend/app app
COPY backend/alembic alembic
COPY backend/alembic.ini backend/sandbox_entry.py ./
COPY sample-repositories sample-repositories
USER 1000:1000
RUN --network=none --mount=type=tmpfs,target=/tmp pip check && /opt/semgrep/bin/python -m pip check && semgrep --version && gitleaks version && npm --version && \
    mkdir -p /tmp/tool-smoke && echo 'print(1)' >/tmp/tool-smoke/check.py && \
    semgrep scan --quiet --no-git-ignore --metrics=off --disable-version-check --jobs 1 --config /app/app/engines/rules/codeguard-multi.yml /tmp/tool-smoke
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]

# Optional single-service desktop. The final default target stays the existing API.
FROM node AS desktop_ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --ignore-scripts --no-audit --no-fund
COPY frontend/ ./
ARG REPOCOOKED_SOURCE_REVISION
RUN npm run build

FROM runtime AS desktop
USER root
RUN mkdir /state && chown 1000:1000 /state
COPY --from=desktop_ui /ui/dist /frontend/dist
USER 1000:1000
CMD ["uvicorn","app.desktop:start_desktop","--factory","--no-proxy-headers","--host","0.0.0.0","--port","8000"]

FROM runtime AS api
