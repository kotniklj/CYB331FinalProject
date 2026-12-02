FROM python:3.11-slim

RUN apt-get update && apt-get install -y \
    git \
    curl \
    bash \
    ca-certificates \
    libatomic1 \
    && rm -rf /var/lib/apt/lists/*
# Install SQLMap
RUN pip install --no-cache-dir sqlmap

# Install Fuxploider (requests>=2.33 breaks it)
RUN git clone https://github.com/almandin/fuxploider.git /opt/fuxploider

RUN python3 -m venv /opt/fuxploider/.venv && \
    /opt/fuxploider/.venv/bin/pip install \
    --no-cache-dir -r /opt/fuxploider/requirements.txt "requests<2.33"

ENV FUXPLOIDER=/opt/fuxploider/fuxploider.py

WORKDIR /app

COPY . .

RUN mkdir -p results

RUN python3 -m pip install --no-cache-dir playwright
RUN python3 -m playwright install --with-deps chromium

CMD ["python3", "pipeline/run_pipeline.py"]
