# OORTIA for a team: one address, the same five read-only tools. How to use it: docs/docker.md
FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS build
RUN pip install --no-cache-dir --root-user-action=ignore uv==0.12.2
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/oortia
WORKDIR /build
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f
# ssh, to check Linux servers. Nothing else is added.
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home oortia && install -d -o oortia -g oortia -m 700 /data
COPY --from=build /opt/oortia /opt/oortia
ENV PATH=/opt/oortia/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    OORTIA_HOME=/data OORTIA_HOST=0.0.0.0 OORTIA_RUN="docker exec -it oortia oortia"
USER oortia
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=4)"]
ENTRYPOINT ["oortia"]
CMD ["serve", "--every", "24h"]
