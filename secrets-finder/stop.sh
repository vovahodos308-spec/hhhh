#!/bin/bash
# Скрипт остановки Secrets Finder для Linux/macOS

echo "========================================"
echo "  Secrets Finder - Остановка проекта"
echo "========================================"
echo ""

echo "Остановка всех сервисов..."
docker-compose stop

echo ""
echo "Проект остановлен."
echo ""
echo "Для полного удаления контейнеров и данных используйте:"
echo "  docker-compose down"
echo ""


