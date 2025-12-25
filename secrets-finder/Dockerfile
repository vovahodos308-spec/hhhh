# Secrets Finder Dockerfile
FROM python:3.11-slim

# Установка метаданных
LABEL maintainer="Secrets Finder Team"
LABEL version="1.0.0"
LABEL description="Professional secrets and data leaks detection tool"

# Установка системных зависимостей
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    git \
    curl \
    wget \
    unzip \
    jq \
    sqlite3 \
    postgresql-client \
    && rm -rf /var/lib/apt/lists/*

# Создание пользователя с домашней директорией
RUN groupadd -r secretsfinder && useradd -r -g secretsfinder -m -d /home/secretsfinder secretsfinder

# Установка рабочих директорий
WORKDIR /app

# Копирование файла с зависимостями
COPY requirements.txt .

# Установка Python зависимостей
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Установка дополнительных инструментов
# TruffleHog - используем API GitHub для получения правильного URL актива
RUN TRUFFLEHOG_VERSION="3.92.4" && \
    ASSET_URL=$(curl -sL "https://api.github.com/repos/trufflesecurity/trufflehog/releases/tags/v${TRUFFLEHOG_VERSION}" | \
                grep -o '"browser_download_url": "[^"]*linux[^"]*amd64[^"]*"' | head -1 | cut -d '"' -f 4) && \
    if [ -n "$ASSET_URL" ]; then \
        wget -q -O /tmp/trufflehog_asset "$ASSET_URL" && \
        (tar -xzf /tmp/trufflehog_asset -C /tmp/ 2>/dev/null || tar -xf /tmp/trufflehog_asset -C /tmp/ 2>/dev/null || true) && \
        (mv /tmp/trufflehog /usr/local/bin/ 2>/dev/null || \
         mv /tmp/trufflehog_linux_amd64 /usr/local/bin/trufflehog 2>/dev/null || \
         mv /tmp/trufflehog_asset /usr/local/bin/trufflehog) && \
        chmod +x /usr/local/bin/trufflehog && \
        rm -f /tmp/trufflehog_asset; \
    fi

# Gitleaks
RUN GITLEAKS_VERSION="8.18.0" && \
    ASSET_URL=$(curl -sL "https://api.github.com/repos/zricethezav/gitleaks/releases/tags/v${GITLEAKS_VERSION}" | \
                grep -o '"browser_download_url": "[^"]*linux[^"]*amd64[^"]*"' | head -1 | cut -d '"' -f 4) && \
    if [ -n "$ASSET_URL" ]; then \
        wget -q -O /tmp/gitleaks_asset "$ASSET_URL" && \
        (tar -xzf /tmp/gitleaks_asset -C /tmp/ 2>/dev/null || tar -xf /tmp/gitleaks_asset -C /tmp/ 2>/dev/null || true) && \
        (mv /tmp/gitleaks /usr/local/bin/ 2>/dev/null || \
         mv /tmp/gitleaks-linux-amd64 /usr/local/bin/gitleaks 2>/dev/null || \
         mv /tmp/gitleaks_asset /usr/local/bin/gitleaks) && \
        chmod +x /usr/local/bin/gitleaks && \
        rm -f /tmp/gitleaks_asset; \
    fi

# Копирование исходного кода
COPY src/ ./src/
COPY config/ ./config/
COPY scripts/ ./scripts/

# Создание необходимых директорий
RUN mkdir -p /data /logs /reports /home/secretsfinder/.bitcoinlib /app/data/bitcoinlib && \
    chown -R secretsfinder:secretsfinder /app /data /logs /reports /home/secretsfinder

# Проверка установки (до переключения пользователя)
RUN python -c "import src.core.engine; print('✅ Secrets Finder installed successfully')" && \
    (trufflehog version 2>/dev/null || echo "⚠️  TruffleHog not installed (optional)") && \
    (gitleaks version 2>/dev/null || echo "⚠️  Gitleaks not installed (optional)")

# Переключение на пользователя
USER secretsfinder

# Установка переменных окружения
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1
ENV BCL_DATABASE_DIR=/app/data/bitcoinlib

# Открытие портов
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import src.core.engine" || exit 1

# Команда по умолчанию
CMD ["python", "src/main.py", "--help"]