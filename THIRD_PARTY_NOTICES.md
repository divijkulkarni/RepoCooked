# Third-party notices

These components retain their own copyright, license and attribution terms. No rights in them are granted by the RepoCooked AGPL-3.0-only license. This inventory is for v0.6.1 release review. It is not clearance to redistribute images or a substitute for upstream source offers.

## Browser distribution

The [browser notices](frontend/public/third-party-notices.txt) reproduce top-level license and notice files for the installed non-development dependencies matching the lock. Ship that file alongside the compiled application. Geist and Geist Mono are copyright 2024 The Geist Project Authors under OFL-1.1. The Lucide notice credits Cole Bemis for Feather portions and the Lucide contributors for the remaining work. Keep the fonts, icons and their terms separate from the application grant.

## Tools, services and images

- [Semgrep CE](https://semgrep.dev/docs/licensing) runs as a separate tool under LGPL-2.1-or-later. Rules have independent terms. Do not assume rights to distribute vendor rules or use them in a hosted scanner. Confirm provenance of the local rules.
- [Gitleaks](https://github.com/gitleaks/gitleaks/blob/v8.30.1/LICENSE) uses MIT terms. [Node.js](https://github.com/nodejs/node/blob/main/LICENSE) includes third-party code. [npm CLI](https://github.com/npm/cli/blob/latest/LICENSE) and its bundled packages have their own notices. Preserve all applicable notices before shipping executables.
- [Redis 7.4](https://redis.io/legal/licenses/) is separately licensed under RSALv2 or SSPLv1. The tested 7.4.12 service has no AGPL option. The Redis Python client is a different package. This project does not relicense either one.
- [Caddy](https://github.com/caddyserver/caddy/blob/master/LICENSE) uses Apache-2.0. [PostgreSQL](https://www.postgresql.org/about/licence/) uses the PostgreSQL License. Base distributions, native wheels, linked libraries, Go modules, tools and image layers have additional terms. Review actual artifacts before any binary release.
- Keep notices and applicable source, modification and relinking rights for LGPL components including Psycopg. Preserve MPL file-level obligations for certifi. Retain applicable Apache notices, MIT and BSD texts, and attribution for any distributed CC-BY data. This source inventory does not include full platform-specific transitive OS or Windows dependencies.

## Python package records

Observed in the Linux application and Semgrep environments. Short license labels are from metadata or wheel notices. Generic BSD labels require the particular upstream text. Local installations may resolve different versions.

| Package | Version | License indication |
|---|---|---|
| alembic | 1.20.1 | MIT |
| amqp | 5.4.2 | BSD |
| annotated-doc | 0.0.7 | MIT |
| annotated-types | 0.9.0 | MIT |
| anyio | 4.17.0 | MIT |
| attrs | 26.1.0 | MIT |
| bandit | 1.9.4 | Apache-2.0 |
| billiard | 4.3.2 | BSD |
| boltons | 21.0.0 | BSD |
| boolean.py | 5.0 | BSD-2-Clause |
| bracex | 3.4 | MIT |
| CacheControl | 0.15.0 | Apache-2.0 |
| celery | 5.7.0 | BSD-3-Clause |
| certifi | 2026.11.20 | MPL-2.0 |
| cffi | 2.1.1 | MIT-0 |
| charset-normalizer | 3.5.3 | MIT |
| click | 8.4.2 | BSD-3-Clause |
| click-didyoumean | 0.3.1 | MIT |
| click-option-group | 0.5.10 | BSD-3-Clause |
| click-plugins | 1.1.1.2 | New BSD |
| click-repl | 0.4.1 | MIT |
| cloudpickle | 3.1.3 | BSD-3-Clause |
| colorama | 0.4.6 | BSD License |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause |
| cyclonedx-python-lib | 11.14.0 | Apache-2.0 |
| defusedxml | 0.7.1 | PSFL |
| exceptiongroup | 1.2.2 | MIT License |
| face | 26.0.1 | BSD-3-Clause (see wheel for bundled terms) |
| fastapi | 0.170.8 | MIT |
| filelock | 4.7.0 | MIT |
| glom | 25.12.0 | BSD-3-Clause (see wheel for bundled terms) |
| googleapis-common-protos | 1.76.0 | Apache-2.0 |
| h11 | 0.16.0 | MIT |
| httpcore | 1.0.9 | BSD-3-Clause |
| httptools | 0.9.0 | MIT |
| httpx | 0.29.0 | BSD-3-Clause |
| httpx-sse | 0.4.3 | MIT |
| idna | 3.22 | BSD-3-Clause |
| Jinja2 | 3.1.6 | BSD License |
| joblib | 1.6.0 | BSD-3-Clause |
| jsonschema | 4.25.1 | MIT |
| jsonschema-specifications | 2025.9.1 | MIT |
| kombu | 5.7.0 | BSD-3-Clause |
| license-expression | 30.4.4 | Apache-2.0 |
| Mako | 1.4.3 | MIT |
| markdown-it-py | 4.4.0 | MIT License |
| MarkupSafe | 3.0.4 | BSD-3-Clause |
| mcp | 1.29.0 | MIT |
| mdurl | 0.1.2 | MIT License |
| msgpack | 1.2.4 | Apache-2.0 |
| narwhals | 2.31.0 | MIT |
| numpy | 2.6.0 | BSD-3-Clause AND 0BSD AND MIT AND CC0-1.0 |
| opentelemetry-api | 1.45.3 | Apache-2.0 |
| opentelemetry-exporter-http-transport | 0.66b3 | Apache-2.0 |
| opentelemetry-exporter-otlp-common | 0.66b3 | Apache-2.0 |
| opentelemetry-exporter-otlp-proto-common | 1.45.3 | Apache-2.0 |
| opentelemetry-exporter-otlp-proto-http | 1.45.3 | Apache-2.0 |
| opentelemetry-instrumentation | 0.66b3 | Apache-2.0 |
| opentelemetry-instrumentation-logging | 0.66b3 | Apache-2.0 |
| opentelemetry-instrumentation-requests | 0.66b3 | Apache-2.0 |
| opentelemetry-instrumentation-threading | 0.66b3 | Apache-2.0 |
| opentelemetry-proto | 1.45.3 | Apache-2.0 |
| opentelemetry-sdk | 1.45.3 | Apache-2.0 |
| opentelemetry-semantic-conventions | 0.66b3 | Apache-2.0 |
| opentelemetry-util-http | 0.66b3 | Apache-2.0 |
| packageurl-python | 0.17.6 | MIT |
| packaging | 26.3 | Apache-2.0 OR BSD-2-Clause |
| peewee | 3.19.0 | MIT (wheel license) |
| pip | 26.3.1 | MIT |
| pip-requirements-parser | 32.0.1 | MIT |
| pip_api | 0.0.35 | Apache-2.0 |
| pip_audit | 2.10.1 | Apache Software License |
| platformdirs | 4.16.0 | MIT |
| prompt_toolkit | 3.0.53 | BSD License |
| protobuf | 7.37.1 | BSD-3-Clause |
| psycopg | 3.3.11 | LGPL-3.0-only |
| psycopg-binary | 3.3.11 | LGPL-3.0-only |
| py-serializable | 2.2.0 | Apache-2.0 |
| pycparser | 3.12 | BSD-3-Clause |
| pydantic | 2.14.4 | MIT |
| pydantic-settings | 2.16.4 | MIT |
| pydantic_core | 2.50.5 | MIT |
| Pygments | 2.21.1 | BSD-2-Clause |
| PyJWT | 2.15.1 | MIT |
| pyparsing | 3.3.4 | MIT |
| python-dateutil | 2.9.0.post0 | Apache-2.0 / BSD (see file) |
| python-dotenv | 1.2.5 | BSD-3-Clause |
| python-multipart | 0.0.37 | Apache-2.0 |
| PyYAML | 6.0.5 | MIT |
| redis | 8.2.1 | MIT |
| referencing | 0.37.0 | MIT |
| requests | 2.34.2 | Apache-2.0 |
| rich | 15.0.0 | MIT |
| rpds-py | 2026.12.2 | MIT |
| ruamel.yaml | 0.19.1 | MIT |
| ruff | 0.17.8 | MIT |
| scikit-learn | 1.10.0 | BSD-3-Clause |
| scipy | 1.18.1 | BSD-3-Clause (see wheel for bundled terms) |
| semantic-version | 2.10.0 | BSD |
| semgrep | 1.190.0 | LGPL-2.1-or-later |
| six | 1.17.0 | MIT |
| sortedcontainers | 2.4.0 | Apache 2.0 |
| SQLAlchemy | 2.1.10 | MIT |
| sse-starlette | 5.0.1 | BSD-3-Clause |
| starlette | 1.11.2 | BSD-3-Clause |
| stevedore | 5.10.0 | Apache-2.0 |
| structlog | 26.1.0 | MIT OR Apache-2.0 |
| threadpoolctl | 3.8.0 | BSD-3-Clause |
| tomli | 2.4.1 | MIT |
| tomli_w | 1.2.0 | MIT License |
| tree-sitter | 0.27.0 | MIT License |
| tree-sitter-c | 0.24.2 | MIT |
| tree-sitter-cpp | 0.23.4 | MIT |
| tree-sitter-go | 0.25.0 | MIT |
| tree-sitter-java | 0.23.5 | MIT |
| tree-sitter-javascript | 0.25.0 | MIT |
| tree-sitter-php | 0.26.0 | MIT |
| tree-sitter-python | 0.25.0 | MIT |
| tree-sitter-ruby | 0.23.1 | MIT |
| tree-sitter-rust | 0.24.2 | MIT |
| tree-sitter-typescript | 0.23.2 | MIT |
| typing-inspection | 0.4.5 | MIT |
| typing_extensions | 4.16.0 | PSF-2.0 |
| tzlocal | 5.4.5 | MIT |
| urllib3 | 2.8.1 | MIT |
| uvicorn | 0.58.0 | BSD-3-Clause |
| uvloop | 0.24.0 | MIT License |
| vine | 5.1.0 | BSD |
| watchfiles | 1.3.0 | MIT |
| wcmatch | 8.5.2 | MIT |
| wcwidth | 0.9.7 | MIT License |
| websockets | 17.4 | BSD-3-Clause |
| wrapt | 2.5.2 | BSD-2-Clause |

## Frontend dependency records

Lockfile entries include nested and platform-specific dependencies. The browser set is a conservative inventory, not a statement that every listed file ships. Development tools are listed separately by scope.

| Package and version | License declaration | Scope |
|---|---|---|
| @alloc/quick-lru@5.3.0 | MIT | build |
| @babel/code-frame@7.29.20 | MIT | build |
| @babel/compat-data@7.29.17 | MIT | build |
| @babel/core@7.29.21 | MIT | build |
| @babel/generator@7.29.21 | MIT | build |
| @babel/helper-compilation-targets@7.29.17 | MIT | build |
| @babel/helper-globals@7.29.17 | MIT | build |
| @babel/helper-module-imports@7.29.17 | MIT | build |
| @babel/helper-module-transforms@7.29.20 | MIT | build |
| @babel/helper-plugin-utils@7.29.17 | MIT | build |
| @babel/helper-string-parser@7.29.20 | MIT | build |
| @babel/helper-validator-identifier@7.29.20 | MIT | build |
| @babel/helper-validator-option@7.29.17 | MIT | build |
| @babel/helpers@7.29.20 | MIT | build |
| @babel/parser@7.29.21 | MIT | build |
| @babel/plugin-transform-react-jsx-self@7.29.7 | MIT | build |
| @babel/plugin-transform-react-jsx-source@7.29.7 | MIT | build |
| @babel/template@7.29.17 | MIT | build |
| @babel/traverse@7.29.20 | MIT | build |
| @babel/types@7.29.20 | MIT | build |
| @esbuild/aix-ppc64@0.25.12 | MIT | build |
| @esbuild/android-arm64@0.25.12 | MIT | build |
| @esbuild/android-arm@0.25.12 | MIT | build |
| @esbuild/android-x64@0.25.12 | MIT | build |
| @esbuild/darwin-arm64@0.25.12 | MIT | build |
| @esbuild/darwin-x64@0.25.12 | MIT | build |
| @esbuild/freebsd-arm64@0.25.12 | MIT | build |
| @esbuild/freebsd-x64@0.25.12 | MIT | build |
| @esbuild/linux-arm64@0.25.12 | MIT | build |
| @esbuild/linux-arm@0.25.12 | MIT | build |
| @esbuild/linux-ia32@0.25.12 | MIT | build |
| @esbuild/linux-loong64@0.25.12 | MIT | build |
| @esbuild/linux-mips64el@0.25.12 | MIT | build |
| @esbuild/linux-ppc64@0.25.12 | MIT | build |
| @esbuild/linux-riscv64@0.25.12 | MIT | build |
| @esbuild/linux-s390x@0.25.12 | MIT | build |
| @esbuild/linux-x64@0.25.12 | MIT | build |
| @esbuild/netbsd-arm64@0.25.12 | MIT | build |
| @esbuild/netbsd-x64@0.25.12 | MIT | build |
| @esbuild/openbsd-arm64@0.25.12 | MIT | build |
| @esbuild/openbsd-x64@0.25.12 | MIT | build |
| @esbuild/openharmony-arm64@0.25.12 | MIT | build |
| @esbuild/sunos-x64@0.25.12 | MIT | build |
| @esbuild/win32-arm64@0.25.12 | MIT | build |
| @esbuild/win32-ia32@0.25.12 | MIT | build |
| @esbuild/win32-x64@0.25.12 | MIT | build |
| @fontsource-variable/geist-mono@6.0.2 | OFL-1.1 | browser set |
| @fontsource-variable/geist@6.0.2 | OFL-1.1 | browser set |
| @jridgewell/gen-mapping@0.3.13 | MIT | build |
| @jridgewell/remapping@2.3.5 | MIT | build |
| @jridgewell/resolve-uri@3.1.3 | MIT | build |
| @jridgewell/sourcemap-codec@1.6.0 | MIT | build |
| @jridgewell/trace-mapping@0.3.31 | MIT | build |
| @nodelib/fs.scandir@2.1.5 | MIT | build |
| @nodelib/fs.stat@2.0.5 | MIT | build |
| @nodelib/fs.walk@1.2.8 | MIT | build |
| @oxlint/binding-android-arm-eabi@1.100.0 | MIT | build |
| @oxlint/binding-android-arm64@1.100.0 | MIT | build |
| @oxlint/binding-darwin-arm64@1.100.0 | MIT | build |
| @oxlint/binding-darwin-x64@1.100.0 | MIT | build |
| @oxlint/binding-freebsd-x64@1.100.0 | MIT | build |
| @oxlint/binding-linux-arm-gnueabihf@1.100.0 | MIT | build |
| @oxlint/binding-linux-arm-musleabihf@1.100.0 | MIT | build |
| @oxlint/binding-linux-arm64-gnu@1.100.0 | MIT | build |
| @oxlint/binding-linux-arm64-musl@1.100.0 | MIT | build |
| @oxlint/binding-linux-ppc64-gnu@1.100.0 | MIT | build |
| @oxlint/binding-linux-riscv64-gnu@1.100.0 | MIT | build |
| @oxlint/binding-linux-riscv64-musl@1.100.0 | MIT | build |
| @oxlint/binding-linux-s390x-gnu@1.100.0 | MIT | build |
| @oxlint/binding-linux-x64-gnu@1.100.0 | MIT | build |
| @oxlint/binding-linux-x64-musl@1.100.0 | MIT | build |
| @oxlint/binding-openharmony-arm64@1.100.0 | MIT | build |
| @oxlint/binding-win32-arm64-msvc@1.100.0 | MIT | build |
| @oxlint/binding-win32-ia32-msvc@1.100.0 | MIT | build |
| @oxlint/binding-win32-x64-msvc@1.100.0 | MIT | build |
| @reduxjs/toolkit@2.17.0 | MIT | browser set |
| @rolldown/pluginutils@1.0.0-beta.27 | MIT | build |
| @rollup/rollup-android-arm-eabi@4.71.1 | MIT | build |
| @rollup/rollup-android-arm64@4.71.1 | MIT | build |
| @rollup/rollup-android-x64@4.71.1 | MIT | build |
| @rollup/rollup-darwin-arm64@4.71.1 | MIT | build |
| @rollup/rollup-darwin-x64@4.71.1 | MIT | build |
| @rollup/rollup-freebsd-arm64@4.71.1 | MIT | build |
| @rollup/rollup-freebsd-x64@4.71.1 | MIT | build |
| @rollup/rollup-linux-arm-gnueabihf@4.71.1 | MIT | build |
| @rollup/rollup-linux-arm-musleabihf@4.71.1 | MIT | build |
| @rollup/rollup-linux-arm64-gnu@4.71.1 | MIT | build |
| @rollup/rollup-linux-arm64-musl@4.71.1 | MIT | build |
| @rollup/rollup-linux-loong64-gnu@4.71.1 | MIT | build |
| @rollup/rollup-linux-loong64-musl@4.71.1 | MIT | build |
| @rollup/rollup-linux-ppc64-gnu@4.71.1 | MIT | build |
| @rollup/rollup-linux-ppc64-musl@4.71.1 | MIT | build |
| @rollup/rollup-linux-riscv64-gnu@4.71.1 | MIT | build |
| @rollup/rollup-linux-riscv64-musl@4.71.1 | MIT | build |
| @rollup/rollup-linux-s390x-gnu@4.71.1 | MIT | build |
| @rollup/rollup-linux-x64-gnu@4.71.1 | MIT | build |
| @rollup/rollup-linux-x64-musl@4.71.1 | MIT | build |
| @rollup/rollup-openbsd-x64@4.71.1 | MIT | build |
| @rollup/rollup-openharmony-arm64@4.71.1 | MIT | build |
| @rollup/rollup-win32-arm64-msvc@4.71.1 | MIT | build |
| @rollup/rollup-win32-ia32-msvc@4.71.1 | MIT | build |
| @rollup/rollup-win32-x64-gnu@4.71.1 | MIT | build |
| @rollup/rollup-win32-x64-msvc@4.71.1 | MIT | build |
| @standard-schema/spec@1.1.0 | MIT | browser set |
| @standard-schema/utils@0.3.0 | MIT | browser set |
| @types/babel__core@7.20.5 | MIT | build |
| @types/babel__generator@7.27.1 | MIT | build |
| @types/babel__template@7.4.4 | MIT | build |
| @types/babel__traverse@7.28.0 | MIT | build |
| @types/d3-array@3.2.2 | MIT | browser set |
| @types/d3-color@3.1.3 | MIT | browser set |
| @types/d3-ease@3.0.2 | MIT | browser set |
| @types/d3-interpolate@3.0.4 | MIT | browser set |
| @types/d3-path@3.1.1 | MIT | browser set |
| @types/d3-scale@4.0.9 | MIT | browser set |
| @types/d3-shape@3.2.0 | MIT | browser set |
| @types/d3-time@3.0.4 | MIT | browser set |
| @types/d3-timer@3.0.2 | MIT | browser set |
| @types/estree@1.0.11 | MIT | build |
| @types/prop-types@15.7.15 | MIT | browser set |
| @types/react-dom@18.3.7 | MIT | build |
| @types/react@18.3.33 | MIT | browser set |
| @vitejs/plugin-react@4.7.0 | MIT | build |
| any-promise@1.3.0 | MIT | build |
| anymatch@3.1.3 | ISC | build |
| arg@5.0.2 | MIT | build |
| autoprefixer@10.7.1 | MIT | build |
| baseline-browser-mapping@2.11.45 | Apache-2.0 | build |
| binary-extensions@2.3.0 | MIT | build |
| braces@3.0.3 | MIT | build |
| browserslist@4.29.6 | MIT | build |
| camelcase-css@2.0.1 | MIT | build |
| caniuse-lite@1.0.30001835 | CC-BY-4.0 | build |
| chokidar@3.6.0 | MIT | build |
| commander@4.1.1 | MIT | build |
| convert-source-map@2.0.0 | MIT | build |
| cookie@1.1.1 | MIT | browser set |
| csstype@3.2.4 | MIT | browser set |
| d3-array@3.2.5 | ISC | browser set |
| d3-color@3.1.1 | ISC | browser set |
| d3-ease@3.0.2 | BSD-3-Clause | browser set |
| d3-format@3.1.3 | ISC | browser set |
| d3-interpolate@3.0.2 | ISC | browser set |
| d3-path@3.1.1 | ISC | browser set |
| d3-scale@4.0.3 | ISC | browser set |
| d3-shape@3.2.1 | ISC | browser set |
| d3-time-format@4.1.1 | ISC | browser set |
| d3-time@3.1.1 | ISC | browser set |
| d3-timer@3.0.2 | ISC | browser set |
| debug@4.4.3 | MIT | build |
| decimal.js-light@2.5.1 | MIT | browser set |
| didyoumean@1.2.2 | Apache-2.0 | build |
| dlv@1.1.3 | MIT | build |
| electron-to-chromium@1.5.513 | ISC | build |
| es-errors@1.3.0 | MIT | build |
| es-toolkit@1.54.0 | MIT | browser set |
| esbuild@0.25.12 | MIT | build |
| escalade@3.2.0 | MIT | build |
| eventemitter3@5.0.4 | MIT | browser set |
| fast-glob@3.3.3 | MIT | build |
| fastq@1.20.5 | ISC | build |
| fdir@6.5.0 | MIT | build |
| fdir@6.5.0 | MIT | build |
| fill-range@7.1.1 | MIT | build |
| fraction.js@5.3.4 | MIT | build |
| fsevents@2.3.3 | MIT | build |
| function-bind@1.1.2 | MIT | build |
| gensync@1.0.0-beta.2 | MIT | build |
| glob-parent@5.1.2 | ISC | build |
| glob-parent@5.1.2 | ISC | build |
| glob-parent@6.0.2 | ISC | build |
| hasown@2.0.4 | MIT | build |
| immer@11.2.26 | MIT | browser set |
| internmap@2.0.3 | ISC | browser set |
| is-binary-path@2.1.0 | MIT | build |
| is-core-module@2.19.0 | MIT | build |
| is-extglob@2.1.1 | MIT | build |
| is-glob@4.0.3 | MIT | build |
| is-number@7.0.0 | MIT | build |
| jiti@1.21.7 | MIT | build |
| js-tokens@4.0.0 | MIT | browser set |
| jsesc@3.1.0 | MIT | build |
| json5@2.2.3 | MIT | build |
| lilconfig@3.1.5 | MIT | build |
| lines-and-columns@1.2.4 | MIT | build |
| loose-envify@1.4.0 | MIT | browser set |
| lru-cache@5.1.1 | ISC | build |
| lucide-react@0.469.0 | ISC | browser set |
| merge2@1.4.1 | MIT | build |
| micromatch@4.0.8 | MIT | build |
| ms@2.1.3 | MIT | build |
| mz@2.7.0 | MIT | build |
| nanoid@3.3.20 | MIT | build |
| node-releases@2.0.70 | MIT | build |
| normalize-path@3.0.0 | MIT | build |
| object-assign@4.1.1 | MIT | build |
| object-hash@3.0.0 | MIT | build |
| oxlint@1.100.0 | MIT | build |
| path-parse@1.0.7 | MIT | build |
| picocolors@1.1.1 | ISC | build |
| picomatch@2.3.2 | MIT | build |
| picomatch@4.0.7 | MIT | build |
| picomatch@4.0.7 | MIT | build |
| pirates@4.0.7 | MIT | build |
| postcss-import@15.1.0 | MIT | build |
| postcss-js@4.1.0 | MIT | build |
| postcss-load-config@6.0.1 | MIT | build |
| postcss-nested@6.2.0 | MIT | build |
| postcss-selector-parser@6.1.6 | MIT | build |
| postcss-value-parser@4.2.0 | MIT | build |
| postcss@8.5.35 | MIT | build |
| queue-microtask@1.2.3 | MIT | build |
| react-dom@18.3.1 | MIT | browser set |
| react-is@18.3.1 | MIT | browser set |
| react-redux@9.3.3 | MIT | browser set |
| react-refresh@0.17.0 | MIT | build |
| react-router-dom@7.18.8 | MIT | browser set |
| react-router@7.18.8 | MIT | browser set |
| react@18.3.1 | MIT | browser set |
| read-cache@1.0.2 | MIT | build |
| readdirp@3.6.0 | MIT | build |
| recharts@3.11.3 | MIT | browser set |
| redux-thunk@3.1.0 | MIT | browser set |
| redux@5.0.1 | MIT | browser set |
| reselect@5.2.0 | MIT | browser set |
| reselect@5.4.0 | MIT | browser set |
| resolve@1.22.14 | MIT | build |
| reusify@1.1.0 | MIT | build |
| rollup@4.71.1 | MIT | build |
| run-parallel@1.2.0 | MIT | build |
| scheduler@0.23.2 | MIT | browser set |
| semver@6.3.2 | ISC | build |
| set-cookie-parser@2.7.3 | MIT | browser set |
| source-map-js@1.3.0 | BSD-3-Clause | build |
| sucrase@3.35.1 | MIT | build |
| supports-preserve-symlinks-flag@1.0.0 | MIT | build |
| tailwindcss@3.4.19 | MIT | build |
| thenify-all@1.6.0 | MIT | build |
| thenify@3.3.1 | MIT | build |
| tiny-invariant@1.3.3 | MIT | browser set |
| tinyglobby@0.2.17 | MIT | build |
| to-regex-range@5.0.1 | MIT | build |
| ts-interface-checker@0.1.13 | Apache-2.0 | build |
| typescript@5.9.3 | Apache-2.0 | build |
| update-browserslist-db@1.4.0 | MIT | build |
| use-sync-external-store@1.7.0 | MIT | browser set |
| util-deprecate@1.0.2 | MIT | build |
| victory-vendor@38.2.1 | MIT AND ISC AND BSD-3-Clause | browser set |
| vite@6.4.6 | MIT | build |
| yallist@3.1.1 | ISC | build |
