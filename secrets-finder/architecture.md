# Архитектура комплексного поисковика секретов

## Обзор системы

Система предназначена для обнаружения утечек конфиденциальных данных в различных средах:
- Облачные хранилища (AWS S3, Azure Blobs, GCP)
- Репозитории кода (GitHub, GitLab)
- Внутренние базы данных и логи
- Коммуникационные платформы (Slack, Jira)

## Компоненты архитектуры

### 1. Engine Core (Ядро системы)
- **Оркестратор**: Управляет всеми модулями сканирования
- **Планировщик**: Настраивает расписание сканирований
- **Конфигуратор**: Управляет правилами и политиками

### 2. Data Sources Module (Источники данных)
- **Cloud Scanner**: Интеграция с Open Raven, CloudBrute
- **Repository Scanner**: Gitleaks, TruffleHog
- **Database Scanner**: Кастомные скрипты для БД
- **Log Scanner**: Анализ логов на предмет PII

### 3. Detection Engine (Модуль детекции)
- **PII Detector**: Nightfall AI, Amazon Macie
- **Crypto Detector**: TruffleHog, Gitleaks с крипто-правилами
- **Secrets Detector**: Общие паттерны секретов

### 4. Validation Module (Модуль валидации)
- **Blockchain Validator**: Chainalysis/Elliptic API
- **Data Classifier**: Amazon Macie ML
- **False Positive Filter**: Правила фильтрации

### 5. Reporting & Alerting (Отчетность и оповещения)
- **Dashboard**: Веб-интерфейс для мониторинга
- **Alert System**: Уведомления о найденных угрозах
- **Report Generator**: Детальные отчеты о сканированиях

## Поток данных

1. **Сканирование**: Движок запускает сканеры на различных источниках
2. **Детекция**: Найденные данные проходят через модули детекции
3. **Валидация**: Подозрительные находки проверяются на достоверность
4. **Классификация**: Данные классифицируются по уровню критичности
5. **Отчетность**: Результаты отображаются в дашборде и отправляются оповещения

## Технологический стек

- **Backend**: Python 3.11, FastAPI
- **Frontend**: React, TypeScript
- **Database**: PostgreSQL для метаданных, Redis для кэша
- **Message Queue**: RabbitMQ для асинхронных задач
- **Containerization**: Docker, Kubernetes
- **Monitoring**: Prometheus, Grafana