"""
Основной движок поисковика секретов
"""
import asyncio
import logging
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from ..core.config import settings
from ..scanners.cloud_scanner import CloudScanner
from ..scanners.repo_scanner import RepoScanner
from ..scanners.database_scanner import DatabaseScanner
from ..detectors.pii_detector import PIIDetector
from ..detectors.crypto_detector import CryptoDetector
from ..validators.blockchain_validator import BlockchainValidator
from ..reporting.reporter import Reporter


class ScanType(Enum):
    """Типы сканирования"""
    CLOUD = "cloud"
    REPOSITORY = "repository"
    DATABASE = "database"
    LOGS = "logs"
    FULL = "full"


class SeverityLevel(Enum):
    """Уровни критичности"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class ScanTarget:
    """Цель сканирования"""
    name: str
    type: ScanType
    config: Dict[str, Any]
    enabled: bool = True


@dataclass
class Finding:
    """Найденная уязвимость"""
    id: str
    scan_id: str
    target_name: str
    type: str
    severity: SeverityLevel
    description: str
    evidence: str
    location: str
    timestamp: datetime
    metadata: Dict[str, Any]
    validated: bool = False
    false_positive: bool = False


@dataclass
class ScanResult:
    """Результат сканирования"""
    scan_id: str
    target_name: str
    scan_type: ScanType
    start_time: datetime
    end_time: Optional[datetime]
    status: str
    findings: List[Finding]
    summary: Dict[str, Any]


class SecretsFinderEngine:
    """Основной движок поисковика секретов"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.scanners = {}
        self.detectors = {}
        self.validators = {}
        self.reporter = Reporter()
        
        self._initialize_components()
    
    def _initialize_components(self):
        """Инициализация компонентов"""
        try:
            # Инициализация сканеров
            self.scanners = {
                ScanType.CLOUD: CloudScanner(),
                ScanType.REPOSITORY: RepoScanner(),
                ScanType.DATABASE: DatabaseScanner(),
            }
            
            # Инициализация детекторов
            self.detectors = {
                'pii': PIIDetector(),
                'crypto': CryptoDetector(),
            }
            
            # Инициализация валидаторов
            self.validators = {
                'blockchain': BlockchainValidator(),
            }
            
            self.logger.info("Компоненты движка успешно инициализированы")
            
        except Exception as e:
            self.logger.error(f"Ошибка инициализации компонентов: {e}")
            raise
    
    async def scan_target(self, target: ScanTarget) -> ScanResult:
        """Сканирование одной цели"""
        scan_id = f"scan_{target.name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        
        self.logger.info(f"Начало сканирования цели: {target.name} (ID: {scan_id})")
        
        scan_result = ScanResult(
            scan_id=scan_id,
            target_name=target.name,
            scan_type=target.type,
            start_time=datetime.now(),
            end_time=None,
            status="running",
            findings=[],
            summary={}
        )
        
        try:
            # Получаем соответствующий сканер
            scanner = self.scanners.get(target.type)
            if not scanner:
                raise ValueError(f"Сканер для типа {target.type} не найден")
            
            # Выполняем сканирование
            raw_data = await scanner.scan(target.config)
            
            # Обрабатываем найденные данные детекторами
            for detector_name, detector in self.detectors.items():
                findings = await detector.detect(raw_data)
                for finding in findings:
                    finding.scan_id = scan_id
                    finding.target_name = target.name
                    scan_result.findings.append(finding)
            
            # Валидация находок
            await self._validate_findings(scan_result.findings)
            
            # Фильтрация ложных срабатываний
            scan_result.findings = await self._filter_findings(scan_result.findings)
            
            # Формирование сводки
            scan_result.summary = self._generate_summary(scan_result.findings)
            scan_result.status = "completed"
            scan_result.end_time = datetime.now()
            
            self.logger.info(f"Сканирование {target.name} завершено. Найдено: {len(scan_result.findings)}")
            
        except Exception as e:
            scan_result.status = "failed"
            scan_result.end_time = datetime.now()
            self.logger.error(f"Ошибка сканирования {target.name}: {e}")
        
        return scan_result
    
    async def scan_multiple(self, targets: List[ScanTarget]) -> List[ScanResult]:
        """Параллельное сканирование нескольких целей"""
        self.logger.info(f"Начало сканирования {len(targets)} целей")
        
        tasks = [self.scan_target(target) for target in targets if target.enabled]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Фильтруем исключения
        valid_results = []
        for result in results:
            if isinstance(result, Exception):
                self.logger.error(f"Ошибка в задаче сканирования: {result}")
            else:
                valid_results.append(result)
        
        return valid_results
    
    async def _validate_findings(self, findings: List[Finding]):
        """Валидация найденных уязвимостей"""
        for finding in findings:
            try:
                # Валидация крипто-ключей
                if finding.type in ['ethereum_private_key', 'bitcoin_private_key', 'mnemonic_phrase']:
                    validator = self.validators.get('blockchain')
                    if validator:
                        is_valid = await validator.validate(finding.evidence, finding.type)
                        finding.validated = True
                        finding.false_positive = not is_valid
                
                # Другие типы валидации
                # TODO: Добавить валидацию PII данных и других типов
                
            except Exception as e:
                self.logger.warning(f"Ошибка валидации находки {finding.id}: {e}")
    
    async def _filter_findings(self, findings: List[Finding]) -> List[Finding]:
        """Фильтрация ложных срабатываний"""
        filtered = []
        
        for finding in findings:
            # Исключаем ложные срабатывания
            if finding.false_positive:
                continue
            
            # Фильтрация по критичности
            if finding.severity == SeverityLevel.LOW and not settings.debug:
                continue
            
            filtered.append(finding)
        
        return filtered
    
    def _generate_summary(self, findings: List[Finding]) -> Dict[str, Any]:
        """Генерация сводки по результатам"""
        summary = {
            'total_findings': len(findings),
            'by_severity': {},
            'by_type': {},
            'validated_count': 0,
            'critical_count': 0
        }
        
        for finding in findings:
            # По критичности
            severity = finding.severity.value
            summary['by_severity'][severity] = summary['by_severity'].get(severity, 0) + 1
            
            # По типу
            finding_type = finding.type
            summary['by_type'][finding_type] = summary['by_type'].get(finding_type, 0) + 1
            
            # Статистика
            if finding.validated:
                summary['validated_count'] += 1
            if finding.severity == SeverityLevel.CRITICAL:
                summary['critical_count'] += 1
        
        return summary
    
    async def generate_report(self, scan_results: List[ScanResult], format: str = "json") -> str:
        """Генерация отчета"""
        return await self.reporter.generate(scan_results, format)