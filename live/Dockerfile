FROM python:3.11-slim@sha256:d53230baf257e695b3d3096b8bfe47bb24ebde171eb74b9d3c5164cf017849cf AS base
WORKDIR /srv
COPY server.py education.png ./

FROM base AS notebook
RUN mkdir /data && chown 101:101 /data
COPY docs_auth.py notebook.html notebook.js ./
COPY notebook.css ./ui.css
USER 101:101
CMD ["python", "-B", "server.py", "notebook"]

FROM base AS console
RUN mkdir /policy && chown 101:101 /policy
COPY console.html console.js control.py ui.css ./
USER 101:101
CMD ["python", "-B", "server.py", "console"]
