# Быстрый старт - Secrets Finder

## Развертывание проекта

### Шаг 1: Подготовка окружения

Убедитесь, что установлены:
- Docker и Docker Compose
- Git (опционально)

### Шаг 2: Настройка конфигурации

Создайте файл `.env` на основе `.env.example`:

```bash
# Windows PowerShell
Copy-Item .env.example .env

# Linux/macOS
cp .env.example .env
```

Отредактируйте `.env` и укажите необходимые настройки (как минимум пароли для БД).

### Шаг 3: Запуск проекта

#### Windows

```powershell
.\deploy.ps1
```

#### Linux/macOS

```bash
chmod +x deploy.sh
./deploy.sh
```

#### Или вручную

```bash
# Создание директорий
mkdir -p data logs reports

# Сборка и запуск
docker-compose build
docker-compose up -d

# Просмотр логов
docker-compose logs -f
```

### Шаг 4: Проверка работы

Откройте в браузере:
- **API**: http://localhost:8000
- **API Docs**: http://localhost:8000/docs
- **Grafana**: http://localhost:3001 (логин: admin, пароль: admin)

### Шаг 5: Запуск сканирования

#### Через API

```bash
curl -X POST "http://localhost:8000/api/v1/scan" \
  -H "Content-Type: application/json" \
  -d '{
    "scan_type": "all",
    "targets": []
  }'
```

#### Через командную строку

```bash
docker-compose exec secrets-finder python src/main.py --scan-type all --output html
```

## Остановка проекта

```bash
docker-compose down
```

## Полезные команды

```bash
# Просмотр статуса
docker-compose ps

# Просмотр логов
docker-compose logs -f secrets-finder

# Перезапуск
docker-compose restart

# Остановка и удаление данных
docker-compose down -v
```

## Дополнительная информация

Подробная документация доступна в:
- `README.md` - общая информация о проекте
- `DEPLOYMENT.md` - детальное руководство по развертыванию
- `architecture.md` - архитектура системы


