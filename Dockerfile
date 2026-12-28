FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS builder

# Build the checked-out package and its runtime dependencies into a local
# wheelhouse. The runtime stage never resolves readtheplan from PyPI.
COPY pyproject.toml README.md LICENSE /build/
COPY src/ /build/src/
RUN python -m pip wheel --no-cache-dir --wheel-dir /wheels /build

FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS runtime

LABEL org.opencontainers.image.title="readtheplan"
LABEL org.opencontainers.image.description="Terraform plan risk analyzer — classifies changes as safe/review/dangerous/irreversible"
LABEL org.opencontainers.image.url="https://readtheplan.dev"
LABEL org.opencontainers.image.source="https://github.com/readtheplan/readtheplan"
LABEL org.opencontainers.image.licenses="MIT"

COPY --from=builder /wheels/ /wheels/
RUN python -m pip install --no-cache-dir --no-compile --no-index \
        --find-links=/wheels readtheplan \
    && rm -rf /wheels \
    && groupadd --gid 10001 readtheplan \
    && useradd --uid 10001 --gid readtheplan \
        --home-dir /home/readtheplan --create-home \
        --shell /usr/sbin/nologin readtheplan \
    && install -d -o readtheplan -g readtheplan \
        /workspace /home/readtheplan/.readtheplan

ENV HOME=/home/readtheplan \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /workspace

USER 10001:10001

ENTRYPOINT ["readtheplan"]
CMD ["--help"]
