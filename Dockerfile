# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
# docker build -t read-receipts . && docker run --rm -v "$PWD/results:/app/results" read-receipts
# Arguments pass through, for example: docker run --rm -v "$PWD/results:/app/results" read-receipts --quick
# The base image is not yet pinned by digest.
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
COPY tests ./tests
ENV PYTHONPATH=/app/src
ENTRYPOINT ["sh", "-c", "python -m unittest discover -s tests -q && exec python -m readreceipts \"$@\"", "--"]
