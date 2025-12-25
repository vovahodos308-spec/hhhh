@echo off
REM Скрипт создания .env файла
echo Создание файла .env...

(
echo # Secrets Finder - Конфигурация окружения
echo.
echo # База данных PostgreSQL
echo DATABASE__HOST=postgres
echo DATABASE__PORT=5432
echo DATABASE__NAME=secrets_finder
echo DATABASE__USER=postgres
echo DATABASE__PASSWORD=secrets_finder_password
echo.
echo # Redis
echo REDIS__HOST=redis
echo REDIS__PORT=6379
echo REDIS__DB=0
echo REDIS__PASSWORD=
echo.
echo # PostgreSQL пароль для docker-compose
echo POSTGRES_PASSWORD=secrets_finder_password
echo.
echo # Grafana пароль
echo GRAFANA_PASSWORD=admin
) > .env

echo Файл .env создан успешно!
echo.
pause

