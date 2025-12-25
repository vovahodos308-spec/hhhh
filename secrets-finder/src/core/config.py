"""
Конфигурационная система для поисковика секретов
"""
import os
from typing import List, Dict, Any
try:
    from pydantic_settings import BaseSettings
except ImportError:
    # Fallback для старых версий pydantic
    from pydantic import BaseSettings


class DatabaseConfig(BaseSettings):
    """Конфигурация базы данных"""
    host: str = "localhost"
    port: int = 5432
    name: str = "secrets_finder"
    user: str = "postgres"
    password: str = ""
    
    @property
    def url(self) -> str:
        return f"postgresql://{self.user}:{self.password}@{self.host}:{self.port}/{self.name}"


class RedisConfig(BaseSettings):
    """Конфигурация Redis"""
    host: str = "localhost"
    port: int = 6379
    db: int = 0
    password: str = ""
    
    @property
    def url(self) -> str:
        auth = f":{self.password}@" if self.password else ""
        return f"redis://{auth}{self.host}:{self.port}/{self.db}"


class CloudConfig(BaseSettings):
    """Конфигурация облачных провайдеров"""
    
    # AWS
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    aws_region: str = "us-east-1"
    
    # Azure
    azure_storage_connection_string: str = ""
    
    # GCP
    gcp_service_account_path: str = ""
    gcp_project_id: str = ""


class BlockchainConfig(BaseSettings):
    """Конфигурация блокчейн API"""
    etherscan_api_key: str = ""
    chainalysis_api_key: str = ""
    elliptic_api_key: str = ""
    
    # Список сетей для мониторинга
    monitored_networks: List[str] = [
        "ethereum",
        "bitcoin", 
        "solana",
        "polygon",
        "binance"
    ]


class ScannerConfig(BaseSettings):
    """Конфигурация сканеров"""
    
    # TruffleHog
    trufflehog_rules_path: str = "config/trufflehog_rules.yaml"
    trufflehog_entropy_threshold: float = 4.5
    
    # Gitleaks
    gitleaks_config_path: str = "config/gitleaks.toml"
    
    # Nightfall AI
    nightfall_api_key: str = ""
    nightfall_confidence_threshold: float = 0.8
    
    # Open Raven
    openraven_api_key: str = ""
    openraven_api_url: str = "https://api.openraven.com"
    
    # Amazon Macie
    macie_region: str = "us-east-1"


class NotificationConfig(BaseSettings):
    """Конфигурация уведомлений"""
    
    # Email
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    
    # Slack
    slack_webhook_url: str = ""
    
    # PagerDuty
    pagerduty_integration_key: str = ""


class Settings(BaseSettings):
    """Основные настройки приложения"""
    
    app_name: str = "Secrets Finder"
    version: str = "1.0.0"
    debug: bool = False
    
    # База данных
    database: DatabaseConfig = DatabaseConfig()
    
    # Redis
    redis: RedisConfig = RedisConfig()
    
    # Облака
    cloud: CloudConfig = CloudConfig()
    
    # Блокчейн
    blockchain: BlockchainConfig = BlockchainConfig()
    
    # Сканеры
    scanners: ScannerConfig = ScannerConfig()
    
    # Уведомления
    notifications: NotificationConfig = NotificationConfig()
    
    # Директории
    data_dir: str = "/data"
    logs_dir: str = "/logs"
    reports_dir: str = "/reports"
    
    # Безопасность
    secret_encryption_key: str = ""
    jwt_secret_key: str = ""
    jwt_expiration_hours: int = 24
    
    class Config:
        env_file = ".env"
        env_nested_delimiter = "__"


# Глобальный экземпляр настроек
settings = Settings()