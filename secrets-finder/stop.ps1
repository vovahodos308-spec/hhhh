# Скрипт остановки Secrets Finder для Windows PowerShell

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  Secrets Finder - Остановка проекта" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "Остановка всех сервисов..." -ForegroundColor Yellow
docker-compose stop

Write-Host ""
Write-Host "Проект остановлен." -ForegroundColor Green
Write-Host ""
Write-Host "Для полного удаления контейнеров и данных используйте:" -ForegroundColor Yellow
Write-Host "  docker-compose down" -ForegroundColor White
Write-Host ""

Read-Host "Нажмите Enter для выхода"


