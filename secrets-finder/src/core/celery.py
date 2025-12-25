"""
Celery конфигурация для фоновых задач
"""
from celery import Celery
from .config import settings

# Создание Celery приложения
celery_app = Celery(
    'secrets_finder',
    broker=f"redis://{settings.redis.host}:{settings.redis.port}/0",
    backend=f"redis://{settings.redis.host}:{settings.redis.port}/0"
)

# Конфигурация Celery
celery_app.conf.update(
    task_serializer='json',
    accept_content=['json'],
    result_serializer='json',
    timezone='UTC',
    enable_utc=True,
    task_track_started=True,
    task_time_limit=30 * 60,  # 30 минут
    task_soft_time_limit=25 * 60,  # 25 минут
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=50,
)

# Автоматическое обнаружение задач
celery_app.autodiscover_tasks(['src'])

