# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Mahdi Akil
# docker build -t read-receipts . && docker run --rm -v "$PWD/results:/app/results" read-receipts
# TODO before release: pin the base image by digest.
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
COPY tests ./tests
ENV PYTHONPATH=/app/src
CMD ["sh", "-c", "python -m unittest discover -s tests -q && python -m readreceipts"]
