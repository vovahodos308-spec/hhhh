# Руководство по развертыванию Secrets Finder

## Быстрый старт

### Windows

```powershell
# Запуск скрипта развертывания
.\deploy.ps1
```

### Linux/macOS

```bash
# Сделать скрипт исполняемым
chmod +x deploy.sh

# Запуск скрипта развертывания
./deploy.sh
```

## Ручное развертывание

### 1. Предварительные требования

- Docker и Docker Compose установлены
- Python 3.11+ (для локальной разработки)
- Минимум 4GB RAM
- 10GB свободного места на диске

### 2. Настройка окружения

```bash
# Копирование файла конфигурации
cp .env.example .env

# Редактирование конфигурации
nano .env  # или используйте любой редактор
```

### 3. Создание необходимых директорий

```bash
mkdir -p data logs reports
```

### 4. Сборка и запуск

```bash
# Сборка образов
docker-compose build

# Запуск всех сервисов
docker-compose up -d

# Просмотр логов
docker-compose logs -f
```

### 5. Проверка статуса

```bash
# Статус всех контейнеров
docker-compose ps

# Проверка здоровья API
curl http://localhost:8000/health
```

## Доступные сервисы

После успешного развертывания доступны следующие сервисы:

- **API Server**: http://localhost:8000
- **API Documentation**: http://localhost:8000/docs
- **Grafana Dashboard**: http://localhost:3001 (admin/admin)
- **Prometheus**: http://localhost:9090
- **PostgreSQL**: localhost:5432
- **Redis**: localhost:6379

## Конфигурация

### Основные настройки (.env)

Обязательные настройки для работы:

```bash
# База данных
DATABASE__HOST=postgres
DATABASE__PORT=5432
DATABASE__NAME=secrets_finder
DATABASE__USER=postgres
DATABASE__PASSWORD=your_secure_password

# Redis
REDIS__HOST=redis
REDIS__PORT=6379

# Безопасность
SECRET_ENCRYPTION_KEY=your_random_string_here
JWT_SECRET_KEY=your_random_string_here
```

### Облачные провайдеры (опционально)

Для сканирования облачных хранилищ настройте соответствующие ключи:

```bash
# AWS
CLOUD__AWS_ACCESS_KEY_ID=your_key
CLOUD__AWS_SECRET_ACCESS_KEY=your_secret

# Azure
CLOUD__AZURE_STORAGE_CONNECTION_STRING=your_connection_string

# GCP
CLOUD__GCP_SERVICE_ACCOUNT_PATH=/path/to/service-account.json
```

## Управление сервисами

### Остановка

```bash
docker-compose down
```

### Перезапуск

```bash
docker-compose restart
```

### Просмотр логов

```bash
# Все логи
docker-compose logs -f

# Конкретный сервис
docker-compose logs -f secrets-finder-api
```

### Обновление

```bash
# Остановка сервисов
docker-compose down

# Обновление кода
git pull

# Пересборка и запуск
docker-compose build
docker-compose up -d
```

## Устранение проблем

### Проблема: Контейнеры не запускаются

```bash
# Проверка логов
docker-compose logs

# Проверка статуса
docker-compose ps

# Пересоздание контейнеров
docker-compose down
docker-compose up -d --force-recreate
```

### Проблема: База данных не подключается

```bash
# Проверка подключения к PostgreSQL
docker-compose exec postgres psql -U postgres -d secrets_finder

# Проверка переменных окружения
docker-compose exec secrets-finder env | grep DATABASE
```

### Проблема: Порты заняты

Измените порты в `docker-compose.yml`:

```yaml
ports:
  - "8001:8000"  # Вместо 8000:8000
```

## Безопасность

### Рекомендации для production

1. **Измените все пароли по умолчанию**
2. **Используйте сильные SECRET_ENCRYPTION_KEY и JWT_SECRET_KEY**
3. **Ограничьте доступ к портам через firewall**
4. **Используйте HTTPS для API**
5. **Регулярно обновляйте зависимости**
6. **Используйте secrets management (Vault, AWS Secrets Manager)**

### Генерация безопасных ключей

```bash
# Генерация случайного ключа
openssl rand -hex 32
```

## Масштабирование

### Горизонтальное масштабирование

```bash
# Запуск нескольких воркеров
docker-compose up -d --scale celery-worker=3
```

### Оптимизация производительности

1. Увеличьте лимиты памяти для контейнеров
2. Используйте Redis для кэширования
3. Настройте connection pooling для БД
4. Используйте SSD для хранения данных

## Мониторинг

### Prometheus метрики

Доступны по адресу: http://localhost:9090

### Grafana дашборды

Предустановленные дашборды доступны в Grafana:
- Secrets Finder Overview
- Scan Statistics
- Finding Trends

## Резервное копирование

### База данных

```bash
# Создание бэкапа
docker-compose exec postgres pg_dump -U postgres secrets_finder > backup.sql

# Восстановление
docker-compose exec -T postgres psql -U postgres secrets_finder < backup.sql
```

### Volumes

```bash
# Бэкап volumes
docker run --rm -v secrets-finder_postgres_data:/data -v $(pwd):/backup alpine tar czf /backup/postgres_backup.tar.gz /data
```

## Поддержка

При возникновении проблем:

1. Проверьте логи: `docker-compose logs`
2. Проверьте документацию в README.md
3. Создайте issue в репозитории проекта


