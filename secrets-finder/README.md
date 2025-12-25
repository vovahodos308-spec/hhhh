# 🔐 Secrets Finder - Комплексный поисковик утечек данных и крипто-секретов

![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)

**Secrets Finder** - это профессиональное решение для обнаружения утечек конфиденциальных данных, персональной информации (PII/PCI) и криптографических секретов в различных средах.

## 🚀 Возможности

### 🌐 Сканирование облачных хранилищ
- **AWS S3** - поиск открытых бакетов и чувствительных файлов
- **Azure Blob Storage** - сканирование контейнеров и объектов
- **GCP Cloud Storage** - анализ бакетов и данных
- **CloudBrute интеграция** - поиск "забытых" хранилищ

### 🔍 Детекция криптографических секретов
- **Ethereum/Bitcoin/Solana приватные ключи**
- **BIP39 мнемонические фразы** (12/24 слова)
- **JWT токены и API ключи**
- **SSH приватные ключи**
- **Валидация через блокчейн API**

### 🛡️ Поиск PII/PCI данных
- **Номера кредитных карт** с проверкой Luhn
- **CVV коды и сроки действия**
- **Email адреса и телефоны**
- **Government ID** (SSN, ИНН, СНИЛС)
- **IBAN/SWIFT коды**

### 🔬 Интеграция с профессиональными инструментами
- **Open Raven** - комплексный поиск PII в облаках
- **Nightfall AI** - ML-анализ контекста
- **Amazon Macie** - автоматическая классификация данных
- **Chainalysis/Elliptic** - блокчейн-форензика

## 📋 Системные требования

- Python 3.11+
- Docker (опционально)
- Доступ к облачным API (AWS, Azure, GCP)
- API ключи для блокчейн сервисов

## 🛠️ Установка и настройка

### 1. Клонирование репозитория
```bash
git clone https://github.com/your-org/secrets-finder.git
cd secrets-finder
```

### 2. Создание виртуального окружения
```bash
python -m venv venv
source venv/bin/activate  # Linux/macOS
# или
venv\Scripts\activate     # Windows
```

### 3. Установка зависимостей
```bash
pip install -r requirements.txt
```

### 4. Конфигурация
```bash
# Копирование файла конфигурации
cp .env.example .env

# Редактирование конфигурации
nano .env
```

### 5. Создание необходимых директорий
```bash
mkdir -p /data /logs /reports
```

## ⚙️ Конфигурация

### Основные настройки (.env)
```bash
# База данных
DATABASE__HOST=localhost
DATABASE__PORT=5432
DATABASE__NAME=secrets_finder
DATABASE__USER=postgres
DATABASE__PASSWORD=your_password

# Облачные провайдеры
CLOUD__AWS_ACCESS_KEY_ID=your_aws_key
CLOUD__AWS_SECRET_ACCESS_KEY=your_aws_secret
CLOUD__AZURE_STORAGE_CONNECTION_STRING=your_azure_connection

# Блокчейн API
BLOCKCHAIN__ETHERSCAN_API_KEY=your_etherscan_key
BLOCKCHAIN__CHAINALYSIS_API_KEY=your_chainalysis_key

# Уведомления
NOTIFICATIONS__SLACK_WEBHOOK_URL=your_slack_webhook
NOTIFICATIONS__SMTP_HOST=smtp.gmail.com
```

### Конфигурация сканеров

#### Gitleaks (config/gitleaks.toml)
Настроен для поиска:
- Крипто-ключей (Ethereum, Bitcoin, Solana)
- Мнемонических фраз BIP39
- Кредитных карт и CVV
- Russian PII (ИНН, СНИЛС)
- IBAN/SWIFT кодов

#### TruffleHog (config/trufflehog_rules.yaml)
Оптимизирован для:
- Высокоточного поиска крипто-секретов
- Валидации через блокчейн API
- Анализа энтропии
- Контекстной детекции

## 🚀 Использование

### Базовое сканирование
```bash
# Сканирование всех источников
python src/main.py --scan-type all

# Только облака
python src/main.py --scan-type cloud

# Только репозитории
python src/main.py --scan-type repo

# Генерация HTML отчета
python src/main.py --output html
```

### Продвинутое использование
```bash
# Сканирование конкретных целей
python src/main.py --target "cloud:my-aws-bucket" --target "repo:github.com/org/repo"

# Только критические находки
python src/main.py --severity critical

# Сканирование с кастомной конфигурацией
python src/main.py --config custom_config.yaml
```

### Docker запуск
```bash
# Сборка образа
docker build -t secrets-finder .

# Запуск сканирования
docker run --rm -v $(pwd)/config:/app/config -v $(pwd)/reports:/app/reports \
  -e DATABASE__HOST=db_host \
  -e CLOUD__AWS_ACCESS_KEY_ID=your_key \
  secrets-finder --scan-type all
```

## 📊 Отчеты

### Форматы отчетов
- **JSON** - структурированные данные для API интеграции
- **HTML** - интерактивный отчет с визуализацией
- **CSV** - для анализа в Excel/Google Sheets
- **PDF** - для передачи руководству

### Структура отчета
```json
{
  "metadata": {
    "generated_at": "2024-01-15T10:30:00",
    "total_scans": 5,
    "total_findings": 23
  },
  "summary": {
    "critical_count": 3,
    "high_count": 7,
    "medium_count": 10,
    "low_count": 3
  },
  "findings": [...],
  "recommendations": [...]
}
```

## 🔔 Уведомления

### Интеграции
- **Slack** - мгновенные оповещения в каналы
- **Email** - детальные отчеты на почту
- **PagerDuty** - эскалация критических инцидентов
- **Webhook** - кастомная интеграция с системами

### Уровни оповещений
- **Critical** - немедленное уведомление по всем каналам
- **High** - email + slack в течение 5 минут
- **Medium** - ежедневный дайджест
- **Low** - еженедельный отчет

## 🛡️ Безопасность

### Защита данных
- Шифрование конфиденциальных находок
- Маскирование PII данных в отчетах
- Безопасное хранение API ключей
- Аудит действий системы

### Рекомендации по развертыванию
```bash
# Использование Vault для секретов
export VAULT_ADDR=https://vault.company.com
vault kv get secrets/secrets-finder

# Ограничение прав доступа
chmod 600 .env
chown secrets-finder:secrets-finder .env

# Регулярная ротация ключей
# Рекомендуется каждые 90 дней
```

## 📈 Производительность

### Оптимизация
- Параллельное сканирование источников
- Кэширование результатов валидации
- Инкрементальные сканирования
- Адаптивная настройка порогов

### Метрики
- Скорость сканирования: ~1GB/минута
- Время валидации ключа: ~2 секунды
- Память: <512MB для больших сканирований
- False positive rate: <5%

## 🤝 Интеграции

### CI/CD
```yaml
# GitHub Actions
- name: Scan for secrets
  uses: ./.github/actions/secrets-finder
  with:
    scan-type: repo
    output: json
    fail-on-critical: true
```

### SIEM системы
```bash
# Отправка в Splunk
curl -X POST "https://splunk.company.com:8088/services/collector/event" \
  -H "Authorization: Splunk $SPLUNK_TOKEN" \
  -d '{"sourcetype": "secrets_finder", "event": {...}}'
```

## 🧪 Тестирование

```bash
# Запуск тестов
python -m pytest tests/

# Тестирование производительности
python -m pytest tests/performance/ -v

# Интеграционные тесты
python -m pytest tests/integration/ -v
```

## 📚 Документация

### API Reference
```python
from src.core.engine import SecretsFinderEngine

engine = SecretsFinderEngine()
results = await engine.scan_multiple(targets)
report = await engine.generate_report(results, 'html')
```

### Расширение функциональности
```python
# Кастомный детектор
class CustomDetector:
    async def detect(self, data):
        # Ваша логика детекции
        pass

# Регистрация детектора
engine.detectors['custom'] = CustomDetector()
```

## 🐛 Устранение проблем

### Частые проблемы

**Ошибка: "API ключ не найден"**
```bash
# Проверьте переменные окружения
echo $CLOUD__AWS_ACCESS_KEY_ID

# Перечитайте .env файл
source .env
```

**Медленное сканирование**
```bash
# Увеличьте количество воркеров
export SECRETS_FINDER_WORKERS=8

# Используйте кэширование
export SECRETS_FINDER_CACHE_ENABLED=true
```

**High false positive rate**
```bash
# Настройте пороги энтропии
export SECRETS_FINDER_ENTROPY_THRESHOLD=4.8

# Добавьте allowlist правила
echo "example.com" >> config/allowlist.txt
```

## 📄 Лицензия

MIT License - см. файл [LICENSE](LICENSE) для деталей

## 🤝 Поддержка

- **GitHub Issues** - баги и фичи
- **Discord** - сообщество и обсуждения
- **Email** - коммерческая поддержка
- **Документация** - полное руководство

## 🗺️ Roadmap

### v1.1 (Q1 2024)
- [ ] UI панель управления
- [ ] GraphQL API
- [ ] Kubernetes оператор
- [ ] Машинное обучение для детекции

### v1.2 (Q2 2024)
- [ ] Поддержка мобильных платформ
- [ ] Интеграция с LDAP/AD
- [ ] Автоматическое исправление
- [ ] Расширенная аналитика

### v2.0 (Q3 2024)
- [ ] Распределенное сканирование
- [ ] Real-time мониторинг
- [ ] AI-ассистент
- [ ] Облачная SaaS версия

---

**⚠️ Важно:** Этот инструмент предназначен для легитимного тестирования безопасности. Используйте его только на системах, где у вас есть разрешение на сканирование.