# A NANDA chapter: one process, state on one volume at /data.
FROM python:3.12-slim

# git: sm-oversight is installed from a pinned commit until it is on PyPI.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin chapter

WORKDIR /app
COPY pyproject.toml README.md ./
COPY nanda_chapter ./nanda_chapter
RUN pip install --no-cache-dir . && rm -rf /root/.cache

COPY deploy/entrypoint.sh /usr/local/bin/chapter-entrypoint
RUN chmod 0755 /usr/local/bin/chapter-entrypoint

ENV CHAPTER_HOME=/data \
    PYTHONUNBUFFERED=1 \
    PORT=8080
EXPOSE 8080
ENTRYPOINT ["chapter-entrypoint"]
