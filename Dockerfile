FROM python:3.11-slim

# Install OpenJDK for PySpark and C++ build tools for fasttext
RUN apt-get update && apt-get install -y --no-install-recommends \
    default-jre-headless \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

ENV JAVA_HOME=/usr/lib/jvm/default-java
ENV PYTHONPATH=/app/src

WORKDIR /app

# Copy uv binary
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

# Copy dependency configs
COPY pyproject.toml uv.lock ./

# Install project dependencies
RUN uv sync --frozen --no-cache

# Copy application source and data artifacts
COPY src/ ./src/
COPY data/ ./data/
COPY models/ ./models/
COPY results/ ./results/
COPY scripts/ ./scripts/

EXPOSE 8000 8501

CMD ["uv", "run", "uvicorn", "cipher.api:app", "--host", "0.0.0.0", "--port", "8000"]
