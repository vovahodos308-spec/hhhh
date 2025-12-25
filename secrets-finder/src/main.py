"""
Основной файл приложения Secrets Finder
"""
import asyncio
import logging
import sys
from pathlib import Path
from typing import List, Dict, Any, Optional
import argparse

from src.core.engine import SecretsFinderEngine, ScanTarget, ScanType
from src.core.config import settings


# Настройка логирования
def setup_logging():
    """Настройка системы логирования"""
    logging.basicConfig(
        level=logging.INFO if not settings.debug else logging.DEBUG,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler(f'{settings.logs_dir}/secrets_finder.log', encoding='utf-8')
        ]
    )


async def main():
    """Основная функция приложения"""
    setup_logging()
    logger = logging.getLogger(__name__)
    
    try:
        # Парсинг аргументов командной строки
        parser = argparse.ArgumentParser(description='Secrets Finder - Поисковик утечек данных и крипто-секретов')
        parser.add_argument('--config', type=str, help='Путь к файлу конфигурации')
        parser.add_argument('--scan-type', type=str, choices=['cloud', 'repo', 'database', 'all'], 
                          default='all', help='Тип сканирования')
        parser.add_argument('--target', type=str, action='append', help='Цели сканирования')
        parser.add_argument('--output', type=str, default='json', 
                          choices=['json', 'html', 'csv', 'pdf'], help='Формат отчета')
        parser.add_argument('--report-path', type=str, help='Путь для сохранения отчета')
        
        args = parser.parse_args()
        
        logger.info("🚀 Запуск Secrets Finder v1.0.0")
        logger.info(f"📊 Тип сканирования: {args.scan_type}")
        logger.info(f"📄 Формат отчета: {args.output}")
        
        # Инициализация движка
        engine = SecretsFinderEngine()
        
        # Определение целей сканирования
        targets = await _prepare_scan_targets(args)
        
        if not targets:
            logger.error("❌ Не указаны цели для сканирования")
            return
        
        logger.info(f"🎯 Найдено целей для сканирования: {len(targets)}")
        
        # Выполнение сканирования
        logger.info("🔍 Начало сканирования...")
        scan_results = await engine.scan_multiple(targets)
        
        logger.info(f"✅ Сканирование завершено. Результатов: {len(scan_results)}")
        
        # Генерация отчета
        logger.info("📋 Генерация отчета...")
        report_path = await engine.generate_report(scan_results, args.output)
        
        logger.info(f"📁 Отчет сохранен: {report_path}")
        
        # Вывод сводки
        await _print_summary(scan_results)
        
        # Отправка уведомлений
        if hasattr(engine, 'reporter'):
            await engine.reporter.send_notifications(report_path, scan_results)
        
        logger.info("🎉 Работа завершена успешно")
        
    except KeyboardInterrupt:
        logger.info("⚠️ Работа прервана пользователем")
    except Exception as e:
        logger.error(f"❌ Критическая ошибка: {e}")
        sys.exit(1)


async def _prepare_scan_targets(args) -> List[ScanTarget]:
    """Подготовка целей сканирования"""
    targets = []
    
    if args.scan_type in ['cloud', 'all']:
        # Сканирование облачных хранилищ
        cloud_targets = await _prepare_cloud_targets(args)
        targets.extend(cloud_targets)
    
    if args.scan_type in ['repo', 'all']:
        # Сканирование репозиториев
        repo_targets = await _prepare_repo_targets(args)
        targets.extend(repo_targets)
    
    if args.scan_type in ['database', 'all']:
        # Сканирование баз данных
        db_targets = await _prepare_db_targets(args)
        targets.extend(db_targets)
    
    # Пользовательские цели
    if args.target:
        for target_str in args.target:
            target = await _parse_custom_target(target_str)
            if target:
                targets.append(target)
    
    return targets


async def _prepare_cloud_targets(args) -> List[ScanTarget]:
    """Подготовка целей для сканирования облаков"""
    targets = []
    
    # AWS S3
    if settings.cloud.aws_access_key_id:
        targets.append(ScanTarget(
            name="aws_s3_scan",
            type=ScanType.CLOUD,
            config={
                'providers': ['aws'],
                'cloudbrute_enabled': True,
                'aws': {
                    'bucket_names': [],  # Пустой список - сканировать все бакеты
                }
            }
        ))
    
    # Azure Blob Storage
    if settings.cloud.azure_storage_connection_string:
        targets.append(ScanTarget(
            name="azure_blob_scan",
            type=ScanType.CLOUD,
            config={
                'providers': ['azure'],
                'azure': {
                    'container_names': [],  # Сканировать все контейнеры
                }
            }
        ))
    
    # GCP Cloud Storage
    if settings.cloud.gcp_service_account_path:
        targets.append(ScanTarget(
            name="gcp_storage_scan",
            type=ScanType.CLOUD,
            config={
                'providers': ['gcp'],
                'gcp': {
                    'bucket_names': [],  # Сканировать все бакеты
                }
            }
        ))
    
    # CloudBrute для поиска открытых хранилищ
    targets.append(ScanTarget(
        name="cloudbrute_scan",
        type=ScanType.CLOUD,
        config={
            'cloudbrute_enabled': True,
            'cloudbrute': {
                'domains': ['example.com', 'test.com'],  # TODO: Получить из конфига
            }
        }
    ))
    
    return targets


async def _prepare_repo_targets(args) -> List[ScanTarget]:
    """Подготовка целей для сканирования репозиториев"""
    targets = []
    
    # TODO: Реализовать сканирование Git репозиториев
    # Интеграция с Gitleaks и TruffleHog
    
    return targets


async def _prepare_db_targets(args) -> List[ScanTarget]:
    """Подготовка целей для сканирования баз данных"""
    targets = []
    
    # TODO: Реализовать сканирование баз данных
    # Поиск PII в таблицах и логах
    
    return targets


async def _parse_custom_target(target_str: str) -> Optional[ScanTarget]:
    """Парсинг пользовательской цели сканирования"""
    try:
        # Формат: type:name=config
        if '=' in target_str:
            type_part, config_part = target_str.split('=', 1)
            
            if ':' in type_part:
                scan_type_str, name = type_part.split(':', 1)
            else:
                scan_type_str = type_part
                name = f"custom_{scan_type_str}"
            
            # Конвертация типа
            scan_type_map = {
                'cloud': ScanType.CLOUD,
                'repo': ScanType.REPOSITORY,
                'database': ScanType.DATABASE,
                'logs': ScanType.LOGS
            }
            
            scan_type = scan_type_map.get(scan_type_str.lower())
            if not scan_type:
                return None
            
            # Парсинг конфигурации
            config = {}
            if config_part:
                # TODO: Реализовать парсинг JSON или key=value формата
                config = {'custom_target': config_part}
            
            return ScanTarget(
                name=name,
                type=scan_type,
                config=config
            )
    
    except Exception as e:
        logging.getLogger(__name__).error(f"Ошибка парсинга цели {target_str}: {e}")
    
    return None


async def _print_summary(scan_results: List[Dict[str, Any]]):
    """Вывод сводки по результатам"""
    logger = logging.getLogger(__name__)
    
    total_findings = 0
    critical_count = 0
    high_count = 0
    
    for result in scan_results:
        findings = result.get('findings', [])
        total_findings += len(findings)
        
        for finding in findings:
            severity = finding.get('severity', 'medium')
            if severity == 'critical':
                critical_count += 1
            elif severity == 'high':
                high_count += 1
    
    logger.info("📊 СВОДКА ПО РЕЗУЛЬТАТАМ:")
    logger.info(f"   Всего сканирований: {len(scan_results)}")
    logger.info(f"   Всего находок: {total_findings}")
    logger.info(f"   Критических: {critical_count}")
    logger.info(f"   Высокий риск: {high_count}")
    
    if critical_count > 0:
        logger.error("⚠️  ОБНАРУЖЕНЫ КРИТИЧЕСКИЕ УЯЗВИМОСТИ!")
    
    if high_count > 0:
        logger.warning("⚠️  ОБНАРУЖЕНЫ УЯЗВИМОСТИ ВЫСОКОГО РИСКА!")


if __name__ == "__main__":
    # Создание необходимых директорий
    Path(settings.data_dir).mkdir(exist_ok=True)
    Path(settings.logs_dir).mkdir(exist_ok=True)
    Path(settings.reports_dir).mkdir(exist_ok=True)
    
    # Запуск приложения
    asyncio.run(main())