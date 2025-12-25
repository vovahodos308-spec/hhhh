# Скрипт развертывания Secrets Finder для Windows PowerShell

Write-Host "🚀 Начало развертывания Secrets Finder..." -ForegroundColor Green

# Проверка наличия Docker
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Host "❌ Docker не установлен. Установите Docker для продолжения." -ForegroundColor Red
    exit 1
}

if (-not (Get-Command docker-compose -ErrorAction SilentlyContinue)) {
    Write-Host "❌ Docker Compose не установлен. Установите Docker Compose для продолжения." -ForegroundColor Red
    exit 1
}

# Создание необходимых директорий
Write-Host "📁 Создание директорий..." -ForegroundColor Yellow
New-Item -ItemType Directory -Force -Path data | Out-Null
New-Item -ItemType Directory -Force -Path logs | Out-Null
New-Item -ItemType Directory -Force -Path reports | Out-Null

# Проверка наличия .env файла
if (-not (Test-Path .env)) {
    Write-Host "⚠️  Файл .env не найден. Создаю из .env.example..." -ForegroundColor Yellow
    if (Test-Path .env.example) {
        Copy-Item .env.example .env
        Write-Host "✅ Файл .env создан. Пожалуйста, отредактируйте его перед запуском." -ForegroundColor Green
    } else {
        Write-Host "❌ Файл .env.example не найден. Создайте .env файл вручную." -ForegroundColor Red
        exit 1
    }
}

# Сборка Docker образов
Write-Host "🔨 Сборка Docker образов..." -ForegroundColor Yellow
docker-compose build

# Запуск сервисов
Write-Host "🚀 Запуск сервисов..." -ForegroundColor Yellow
docker-compose up -d

# Ожидание готовности PostgreSQL
Write-Host "⏳ Ожидание готовности PostgreSQL..." -ForegroundColor Yellow
Start-Sleep -Seconds 10

# Проверка статуса сервисов
Write-Host "📊 Проверка статуса сервисов..." -ForegroundColor Yellow
docker-compose ps

Write-Host ""
Write-Host "✅ Развертывание завершено!" -ForegroundColor Green
Write-Host ""
Write-Host "📋 Доступные сервисы:" -ForegroundColor Cyan
Write-Host "   - API: http://localhost:8000"
Write-Host "   - API Docs: http://localhost:8000/docs"
Write-Host "   - Grafana: http://localhost:3001 (admin/admin)"
Write-Host "   - Prometheus: http://localhost:9090"
Write-Host ""
Write-Host "📝 Полезные команды:" -ForegroundColor Cyan
Write-Host "   - Просмотр логов: docker-compose logs -f"
Write-Host "   - Остановка: docker-compose down"
Write-Host "   - Перезапуск: docker-compose restart"
Write-Host ""


