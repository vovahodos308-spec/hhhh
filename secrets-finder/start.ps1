# Скрипт запуска Secrets Finder для Windows PowerShell

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  Secrets Finder - Запуск проекта" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

# Проверка наличия Docker
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "[ОШИБКА] Docker не установлен или не найден в PATH" -ForegroundColor Red
    Write-Host "Установите Docker Desktop: https://www.docker.com/products/docker-desktop" -ForegroundColor Yellow
    Read-Host "Нажмите Enter для выхода"
    exit 1
}

# Проверка наличия docker-compose
if (-not (Get-Command docker-compose -ErrorAction SilentlyContinue)) {
    Write-Host "[ОШИБКА] Docker Compose не установлен или не найден в PATH" -ForegroundColor Red
    Read-Host "Нажмите Enter для выхода"
    exit 1
}

# Проверка наличия .env файла
if (-not (Test-Path .env)) {
    Write-Host "[ПРЕДУПРЕЖДЕНИЕ] Файл .env не найден" -ForegroundColor Yellow
    if (Test-Path .env.example) {
        Write-Host "Создаю .env из .env.example..." -ForegroundColor Yellow
        Copy-Item .env.example .env
        Write-Host "Файл .env создан. Пожалуйста, отредактируйте его перед запуском." -ForegroundColor Yellow
        Write-Host ""
        Read-Host "Нажмите Enter для продолжения"
    } else {
        Write-Host "[ОШИБКА] Файл .env.example не найден" -ForegroundColor Red
        Read-Host "Нажмите Enter для выхода"
        exit 1
    }
}

# Создание директорий
Write-Host "[ШАГ 1/3] Создание необходимых директорий..." -ForegroundColor Green
New-Item -ItemType Directory -Force -Path data | Out-Null
New-Item -ItemType Directory -Force -Path logs | Out-Null
New-Item -ItemType Directory -Force -Path reports | Out-Null

# Сборка образов
Write-Host "[ШАГ 2/3] Проверка и сборка Docker образов..." -ForegroundColor Green
$env:COMPOSE_PROJECT_NAME="secrets-finder"
docker-compose build

# Запуск сервисов
Write-Host "[ШАГ 3/3] Запуск сервисов..." -ForegroundColor Green
$env:COMPOSE_PROJECT_NAME="secrets-finder"
docker-compose up -d

# Ожидание готовности
Write-Host ""
Write-Host "Ожидание готовности сервисов..." -ForegroundColor Yellow
Start-Sleep -Seconds 10

# Проверка статуса
Write-Host ""
Write-Host "Проверка статуса сервисов..." -ForegroundColor Yellow
docker-compose ps

Write-Host ""
Write-Host "========================================" -ForegroundColor Green
Write-Host "  Проект успешно запущен!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Green
Write-Host ""
Write-Host "Доступные сервисы:" -ForegroundColor Cyan
Write-Host "  - API: http://localhost:8000" -ForegroundColor White
Write-Host "  - API Docs: http://localhost:8000/docs" -ForegroundColor White
Write-Host "  - Grafana: http://localhost:3001 (admin/admin)" -ForegroundColor White
Write-Host "  - Prometheus: http://localhost:9090" -ForegroundColor White
Write-Host ""
Write-Host "Полезные команды:" -ForegroundColor Cyan
Write-Host "  - Просмотр логов: docker-compose logs -f" -ForegroundColor White
Write-Host "  - Остановка: docker-compose stop" -ForegroundColor White
Write-Host "  - Полная остановка: docker-compose down" -ForegroundColor White
Write-Host "  - Перезапуск: docker-compose restart" -ForegroundColor White
Write-Host ""

# Опция просмотра логов
$response = Read-Host "Показать логи? (y/n)"
if ($response -eq 'y' -or $response -eq 'Y') {
    Write-Host ""
    Write-Host "Просмотр логов (Ctrl+C для выхода)..." -ForegroundColor Yellow
    docker-compose logs -f
}


