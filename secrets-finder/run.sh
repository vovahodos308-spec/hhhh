#!/bin/bash
# Скрипт запуска Secrets Finder для Linux/macOS

set -e

echo "========================================"
echo "  Secrets Finder - Запуск проекта"
echo "========================================"
echo ""

# Проверка наличия Docker
if ! command -v docker &> /dev/null; then
    echo "[ОШИБКА] Docker не установлен"
    echo "Установите Docker: https://docs.docker.com/get-docker/"
    exit 1
fi

# Проверка наличия docker-compose
if ! command -v docker-compose &> /dev/null; then
    echo "[ОШИБКА] Docker Compose не установлен"
    exit 1
fi

# Проверка наличия .env файла
if [ ! -f .env ]; then
    echo "[ПРЕДУПРЕЖДЕНИЕ] Файл .env не найден"
    if [ -f .env.example ]; then
        echo "Создаю .env из .env.example..."
        cp .env.example .env
        echo "Файл .env создан. Пожалуйста, отредактируйте его перед запуском."
        echo ""
        read -p "Нажмите Enter для продолжения..."
    else
        echo "[ОШИБКА] Файл .env.example не найден"
        exit 1
    fi
fi

# Создание директорий
echo "[ШАГ 1/3] Создание необходимых директорий..."
mkdir -p data logs reports

# Сборка образов
echo "[ШАГ 2/3] Проверка и сборка Docker образов..."
docker-compose build

# Запуск сервисов
echo "[ШАГ 3/3] Запуск сервисов..."
docker-compose up -d

# Ожидание готовности
echo ""
echo "Ожидание готовности сервисов..."
sleep 10

# Проверка статуса
echo ""
echo "Проверка статуса сервисов..."
docker-compose ps

echo ""
echo "========================================"
echo "  Проект успешно запущен!"
echo "========================================"
echo ""
echo "Доступные сервисы:"
echo "  - API: http://localhost:8000"
echo "  - API Docs: http://localhost:8000/docs"
echo "  - Grafana: http://localhost:3001 (admin/admin)"
echo "  - Prometheus: http://localhost:9090"
echo ""
echo "Полезные команды:"
echo "  - Просмотр логов: docker-compose logs -f"
echo "  - Остановка: docker-compose stop"
echo "  - Полная остановка: docker-compose down"
echo "  - Перезапуск: docker-compose restart"
echo ""

# Опция просмотра логов
read -p "Показать логи? (y/n) " -n 1 -r
echo ""
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo ""
    echo "Просмотр логов (Ctrl+C для выхода)..."
    docker-compose logs -f
fi


