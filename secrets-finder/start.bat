@echo off
REM Скрипт запуска Secrets Finder для Windows
chcp 65001 >nul
echo ========================================
echo   Secrets Finder - Запуск проекта
echo ========================================
echo.

REM Проверка на кириллицу в пути
echo %CD% | findstr /R "[А-Яа-яЁё]" >nul
if %errorlevel% equ 0 (
    echo [ОШИБКА] Обнаружена кириллица в пути к проекту!
    echo.
    echo Текущий путь: %CD%
    echo.
    echo Docker не может работать с кириллицей в путях.
    echo.
    echo РЕШЕНИЕ:
    echo 1. Переместите проект в папку с латинскими символами
    echo    Например: C:\Users\ihorp\Desktop\secrets-finder
    echo.
    echo 2. Или переименуйте текущую папку
    echo.
    echo См. файл БЫСТРОЕ_РЕШЕНИЕ.txt для подробностей
    echo.
    pause
    exit /b 1
)

echo.

REM Проверка наличия Docker
where docker >nul 2>&1
if %errorlevel% neq 0 (
    echo [ОШИБКА] Docker не установлен или не найден в PATH
    echo Установите Docker Desktop: https://www.docker.com/products/docker-desktop
    pause
    exit /b 1
)

REM Проверка наличия docker-compose
where docker-compose >nul 2>&1
if %errorlevel% neq 0 (
    echo [ОШИБКА] Docker Compose не установлен или не найден в PATH
    pause
    exit /b 1
)

REM Проверка наличия .env файла
if not exist .env (
    echo [ПРЕДУПРЕЖДЕНИЕ] Файл .env не найден
    if exist .env.example (
        echo Создаю .env из .env.example...
        copy .env.example .env >nul
        echo Файл .env создан. Пожалуйста, отредактируйте его перед запуском.
        echo Нажмите любую клавишу для продолжения...
        pause >nul
    ) else (
        echo [ОШИБКА] Файл .env.example не найден
        pause
        exit /b 1
    )
)

REM Создание директорий
if not exist data mkdir data
if not exist logs mkdir logs
if not exist reports mkdir reports

echo.
echo [1/3] Проверка Docker образов...
set COMPOSE_PROJECT_NAME=secrets-finder
docker-compose build

echo [2/3] Запуск сервисов...
set COMPOSE_PROJECT_NAME=secrets-finder
docker-compose up -d

echo [3/3] Ожидание готовности сервисов...
timeout /t 10 /nobreak >nul

echo.
echo ========================================
echo   Проект успешно запущен!
echo ========================================
echo.
echo Доступные сервисы:
echo   - API: http://localhost:8000
echo   - API Docs: http://localhost:8000/docs
echo   - Grafana: http://localhost:3001
echo   - Prometheus: http://localhost:9090
echo.
echo Полезные команды:
echo   - Просмотр логов: docker-compose logs -f
echo   - Остановка: docker-compose stop
echo   - Полная остановка: docker-compose down
echo.
echo Нажмите любую клавишу для просмотра логов...
pause >nul

docker-compose logs -f


