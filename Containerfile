FROM docker.io/library/python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# Lint and test tools for ./check.sh, pinned.
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore ruff==0.17.6 pytest==9.2.0 \
    && ruff --version && pytest --version

WORKDIR /work
