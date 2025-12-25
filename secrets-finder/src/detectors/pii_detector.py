"""
Детектор PII/PCI данных (Nightfall AI, Amazon Macie интеграция)
"""
import asyncio
import logging
import re
from typing import List, Dict, Any, Optional
import json
from dataclasses import dataclass

from ..core.config import settings


@dataclass
class PIIPattern:
    """Шаблон для поиска PII данных"""
    name: str
    pattern: re.Pattern
    severity: str
    confidence: float
    description: str
    category: str


class PIIDetector:
    """Детектор персональных идентификационных данных (PII) и финансовой информации"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # Инициализация паттернов PII
        self.pii_patterns = self._initialize_pii_patterns()
        
        # Настройки для Nightfall AI
        self.nightfall_enabled = bool(settings.scanners.nightfall_api_key)
        
        # Настройки для Amazon Macie
        self.macie_enabled = bool(settings.scanners.macie_region)
    
    def _initialize_pii_patterns(self) -> List[PIIPattern]:
        """Инициализация паттернов для поиска PII данных"""
        patterns = [
            # Email адреса
            PIIPattern(
                name="email_address",
                pattern=re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'),
                severity="medium",
                confidence=0.9,
                description="Email адрес",
                category="contact"
            ),
            
            # Телефонные номера (международный формат)
            PIIPattern(
                name="phone_number",
                pattern=re.compile(r'\+?\d{1,3}[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}'),
                severity="medium",
                confidence=0.8,
                description="Телефонный номер",
                category="contact"
            ),
            
            # Номера кредитных карт (Visa, MasterCard, Amex)
            PIIPattern(
                name="credit_card_number",
                pattern=re.compile(r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3[0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b'),
                severity="high",
                confidence=0.85,
                description="Номер кредитной карты",
                category="financial"
            ),
            
            # CVV коды карт
            PIIPattern(
                name="credit_card_cvv",
                pattern=re.compile(r'\b(?:cvv|cvc|cid)\s*[:=]?\s*[0-9]{3,4}\b', re.IGNORECASE),
                severity="critical",
                confidence=0.9,
                description="CVV код кредитной карты",
                category="financial"
            ),
            
            # Срок действия карт
            PIIPattern(
                name="credit_card_expiry",
                pattern=re.compile(r'\b(0[1-9]|1[0-2])\/([0-9]{2}|[0-9]{4})\b'),
                severity="medium",
                confidence=0.7,
                description="Срок действия кредитной карты",
                category="financial"
            ),
            
            # SSN (Social Security Number - США)
            PIIPattern(
                name="ssn",
                pattern=re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
                severity="high",
                confidence=0.8,
                description="Social Security Number",
                category="government_id"
            ),
            
            # Паспортные номера (общий паттерн)
            PIIPattern(
                name="passport_number",
                pattern=re.compile(r'\b[A-Z]{1,2}[0-9]{6,9}\b'),
                severity="high",
                confidence=0.7,
                description="Номер паспорта",
                category="government_id"
            ),
            
            # ИНН (Россия)
            PIIPattern(
                name="russian_inn",
                pattern=re.compile(r'\b(?:[0-9]{10}|[0-9]{12})\b'),
                severity="medium",
                confidence=0.6,
                description="ИНН (Россия)",
                category="government_id"
            ),
            
            # СНИЛС (Россия)
            PIIPattern(
                name="russian_snils",
                pattern=re.compile(r'\b\d{3}-\d{3}-\d{3}\s\d{2}\b'),
                severity="high",
                confidence=0.9,
                description="СНИЛС (Россия)",
                category="government_id"
            ),
            
            # Номера банковских счетов (IBAN)
            PIIPattern(
                name="iban",
                pattern=re.compile(r'\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7}([A-Z0-9]?){0,16}\b'),
                severity="high",
                confidence=0.85,
                description="IBAN банковский счет",
                category="financial"
            ),
            
            # SWIFT коды
            PIIPattern(
                name="swift_code",
                pattern=re.compile(r'\b[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?\b'),
                severity="medium",
                confidence=0.8,
                description="SWIFT код банка",
                category="financial"
            ),
            
            # IP адреса
            PIIPattern(
                name="ip_address",
                pattern=re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'),
                severity="low",
                confidence=0.7,
                description="IP адрес",
                category="technical"
            ),
            
            # MAC адреса
            PIIPattern(
                name="mac_address",
                pattern=re.compile(r'\b([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})\b'),
                severity="low",
                confidence=0.8,
                description="MAC адрес",
                category="technical"
            ),
            
            # Дата рождения (DD/MM/YYYY или MM/DD/YYYY)
            PIIPattern(
                name="birth_date",
                pattern=re.compile(r'\b(?:0[1-9]|[12][0-9]|3[01])[-/.](?:0[1-9]|1[0-2])[-/.](?:19|20)\d{2}\b|\b(?:0[1-9]|1[0-2])[-/.](?:0[1-9]|[12][0-9]|3[01])[-/.](?:19|20)\d{2}\b'),
                severity="medium",
                confidence=0.6,
                description="Дата рождения",
                category="personal"
            ),
            
            # Адреса (упрощенный паттерн)
            PIIPattern(
                name="street_address",
                pattern=re.compile(r'\d+\s+[A-Z][a-z]+\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr)\b', re.IGNORECASE),
                severity="medium",
                confidence=0.7,
                description="Уличный адрес",
                category="location"
            ),
            
            # ZIP/Postal коды
            PIIPattern(
                name="postal_code",
                pattern=re.compile(r'\b\d{5}(?:-\d{4})?\b|\b[A-Z]{1,2}[0-9][A-Z0-9]? [0-9][A-Z]{2}\b'),
                severity="low",
                confidence=0.6,
                description="Почтовый индекс",
                category="location"
            )
        ]
        
        return patterns
    
    async def detect(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Основной метод детекции PII данных"""
        findings = []
        
        for item in data:
            try:
                # Получаем текстовое содержимое
                if isinstance(item.get('content'), str):
                    text_content = item['content']
                else:
                    text_content = str(item)
                
                # Локальная детекция по паттернам
                pattern_findings = await self._detect_patterns(text_content, item)
                findings.extend(pattern_findings)
                
                # Nightfall AI интеграция
                if self.nightfall_enabled:
                    nightfall_findings = await self._detect_with_nightfall(text_content, item)
                    findings.extend(nightfall_findings)
                
                # Amazon Macie интеграция (для файлов в S3)
                if self.macie_enabled and item.get('location', '').startswith('s3://'):
                    macie_findings = await self._detect_with_macie(item)
                    findings.extend(macie_findings)
                
            except Exception as e:
                self.logger.error(f"Ошибка анализа элемента: {e}")
        
        return findings
    
    async def _detect_patterns(self, text: str, source_item: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Детекция PII по локальным паттернам"""
        findings = []
        
        for pii_pattern in self.pii_patterns:
            try:
                matches = pii_pattern.pattern.finditer(text)
                
                for match in matches:
                    # Дополнительная валидация для некоторых типов
                    if not await self._validate_pii_match(pii_pattern.name, match.group(), text):
                        continue
                    
                    finding = {
                        'type': pii_pattern.name,
                        'category': pii_pattern.category,
                        'evidence': self._mask_sensitive_data(match.group(), pii_pattern.name),
                        'raw_evidence': match.group(),
                        'location': source_item.get('location', 'unknown'),
                        'context': self._get_context(text, match.start(), match.end()),
                        'severity': pii_pattern.severity,
                        'confidence': pii_pattern.confidence,
                        'metadata': {
                            'pattern': pii_pattern.name,
                            'description': pii_pattern.description,
                            'start_pos': match.start(),
                            'end_pos': match.end(),
                            'line_number': text[:match.start()].count('\n') + 1
                        }
                    }
                    
                    findings.append(finding)
            
            except Exception as e:
                self.logger.error(f"Ошибка паттерна {pii_pattern.name}: {e}")
        
        return findings
    
    async def _detect_with_nightfall(self, text: str, source_item: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Интеграция с Nightfall AI для контекстного анализа"""
        findings = []
        
        try:
            # TODO: Реализовать Nightfall API интеграцию
            # Nightfall использует машинное обучение для лучшего контекста
            
            # Пример структуры вызова API:
            # headers = {'Authorization': f'Bearer {settings.scanners.nightfall_api_key}'}
            # data = {'text': text, 'confidenceThreshold': settings.scanners.nightfall_confidence_threshold}
            # response = await httpx.post('https://api.nightfall.ai/v2/scan', headers=headers, json=data)
            
            pass
        
        except Exception as e:
            self.logger.error(f"Ошибка Nightfall AI: {e}")
        
        return findings
    
    async def _detect_with_macie(self, item: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Интеграция с Amazon Macie для анализа файлов в S3"""
        findings = []
        
        try:
            # TODO: Реализовать Amazon Macie интеграцию
            # Macie автоматически классифицирует данные в S3
            
            # Пример использования boto3 для Macie:
            # import boto3
            # macie = boto3.client('macie2', region_name=settings.scanners.macie_region)
            # 
            # # Запуск сканирования S3 объекта
            # response = macie.create_classification_job(
            #     jobType='ONE_TIME',
            #     s3JobDefinition={
            #         'bucketDefinitions': [{
            #             'accountId': '123456789012',
            #             'buckets': [bucket_name]
            #         }]
            #     }
            # )
            
            pass
        
        except Exception as e:
            self.logger.error(f"Ошибка Amazon Macie: {e}")
        
        return findings
    
    async def _validate_pii_match(self, pattern_name: str, match: str, full_text: str) -> bool:
        """Валидация PII совпадений"""
        
        if pattern_name == 'credit_card_number':
            # Проверка валидности номера кредитной карты (Luhn algorithm)
            return self._validate_credit_card(match)
        
        elif pattern_name == 'email_address':
            # Дополнительная проверка email
            return self._validate_email(match)
        
        elif pattern_name == 'russian_inn':
            # Проверка контрольных цифр ИНН
            return self._validate_russian_inn(match)
        
        elif pattern_name == 'russian_snils':
            # Проверка контрольной суммы СНИЛС
            return self._validate_russian_snils(match)
        
        return True
    
    def _validate_credit_card(self, card_number: str) -> bool:
        """Проверка номера кредитной карты по алгоритму Луна"""
        try:
            # Удаление пробелов и дефисов
            number = re.sub(r'[\s-]', '', card_number)
            
            if not number.isdigit():
                return False
            
            # Алгоритм Луна
            total = 0
            num_digits = len(number)
            oddeven = num_digits & 1
            
            for i, digit in enumerate(number):
                digit = int(digit)
                
                if ((i & 1) ^ oddeven) == 0:
                    digit *= 2
                    if digit > 9:
                        digit -= 9
                
                total += digit
            
            return total % 10 == 0
        
        except:
            return False
    
    def _validate_email(self, email: str) -> bool:
        """Дополнительная валидация email"""
        try:
            # Базовая проверка структуры
            if '@' not in email or '.' not in email.split('@')[-1]:
                return False
            
            # Проверка на распространенные фейковые домены
            fake_domains = ['example.com', 'test.com', 'demo.com', 'fake.com']
            domain = email.split('@')[-1].lower()
            
            if domain in fake_domains:
                return False
            
            return True
        
        except:
            return False
    
    def _validate_russian_inn(self, inn: str) -> bool:
        """Проверка контрольных цифр ИНН"""
        try:
            if len(inn) == 10:
                # ИНН для юридического лица
                weights = [2, 4, 10, 3, 5, 9, 4, 6, 8]
                checksum = sum(int(inn[i]) * weights[i] for i in range(9)) % 11 % 10
                return checksum == int(inn[9])
            
            elif len(inn) == 12:
                # ИНН для физического лица
                weights1 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
                weights2 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
                
                checksum1 = sum(int(inn[i]) * weights1[i] for i in range(10)) % 11 % 10
                checksum2 = sum(int(inn[i]) * weights2[i] for i in range(11)) % 11 % 10
                
                return checksum1 == int(inn[10]) and checksum2 == int(inn[11])
        
        except:
            pass
        
        return False
    
    def _validate_russian_snils(self, snils: str) -> bool:
        """Проверка контрольной суммы СНИЛС"""
        try:
            # Удаление дефисов и пробелов
            number = re.sub(r'[-\s]', '', snils)
            
            if len(number) != 11 or not number.isdigit():
                return False
            
            # Расчет контрольной суммы
            weights = [9, 8, 7, 6, 5, 4, 3, 2, 1]
            total = sum(int(number[i]) * weights[i] for i in range(9))
            
            if total < 100:
                checksum = total
            elif total == 100 or total == 101:
                checksum = 0
            else:
                checksum = total % 101
            
            return checksum == int(number[9:11])
        
        except:
            return False
    
    def _mask_sensitive_data(self, data: str, data_type: str) -> str:
        """Маскирование чувствительных данных"""
        if data_type in ['credit_card_number', 'ssn', 'passport_number']:
            # Показываем только последние 4 цифры
            if len(data) > 4:
                return '*' * (len(data) - 4) + data[-4:]
        
        elif data_type == 'email_address':
            # Маскируем email
            parts = data.split('@')
            if len(parts) == 2:
                username = parts[0]
                if len(username) > 2:
                    masked_username = username[0] + '*' * (len(username) - 2) + username[-1]
                    return f"{masked_username}@{parts[1]}"
        
        elif data_type == 'phone_number':
            # Показываем только последние 4 цифры телефона
            digits = re.sub(r'[^\d]', '', data)
            if len(digits) > 4:
                return '*' * (len(data) - 4) + data[-4:]
        
        return data
    
    def _get_context(self, text: str, start: int, end: int, context_size: int = 50) -> str:
        """Получение контекста вокруг совпадения"""
        context_start = max(0, start - context_size)
        context_end = min(len(text), end + context_size)
        
        context = text[context_start:context_end]
        return context.strip()
    
    async def classify_sensitivity(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Классификация уровня чувствительности данных"""
        classification = {
            'sensitivity_level': 'low',
            'risk_score': 0,
            'categories': {},
            'compliance_flags': []
        }
        
        # Подсчет находок по категориям и уровням критичности
        for finding in findings:
            category = finding.get('category', 'unknown')
            severity = finding.get('severity', 'medium')
            
            classification['categories'][category] = classification['categories'].get(category, 0) + 1
            
            # Расчет риска
            severity_scores = {'low': 1, 'medium': 3, 'high': 7, 'critical': 10}
            classification['risk_score'] += severity_scores.get(severity, 3)
        
        # Определение общего уровня чувствительности
        if classification['risk_score'] >= 50:
            classification['sensitivity_level'] = 'critical'
        elif classification['risk_score'] >= 20:
            classification['sensitivity_level'] = 'high'
        elif classification['risk_score'] >= 10:
            classification['sensitivity_level'] = 'medium'
        
        # Проверка на соответствие требованиям (GDPR, PCI DSS и т.д.)
        if classification['categories'].get('government_id', 0) > 0:
            classification['compliance_flags'].append('GDPR_PII_DETECTED')
        
        if classification['categories'].get('financial', 0) > 0:
            classification['compliance_flags'].append('PCI_DSS_DATA_DETECTED')
        
        if classification['risk_score'] > 30:
            classification['compliance_flags'].append('IMMEDIATE_ACTION_REQUIRED')
        
        return classification
    
    async def generate_remediation_recommendations(self, findings: List[Dict[str, Any]]) -> List[str]:
        """Генерация рекомендаций по исправлению"""
        recommendations = []
        
        # Анализ находок и генерация рекомендаций
        categories_found = set(finding.get('category') for finding in findings)
        
        if 'financial' in categories_found:
            recommendations.append(
                "Обнаружены финансовые данные. Немедленно проверьте соответствие PCI DSS требованиям "
                "и ограничьте доступ к данным."
            )
        
        if 'government_id' in categories_found:
            recommendations.append(
                "Обнаружены governmental ID данные. Проверьте соответствие GDPR требованиям "
                "и реализуйте механизмы шифрования PII."
            )
        
        if 'contact' in categories_found:
            recommendations.append(
                "Обнаружены контактные данные. Рассмотрите возможность анонимизации или шифрования."
            )
        
        # Проверка на критические находки
        critical_findings = [f for f in findings if f.get('severity') == 'critical']
        if critical_findings:
            recommendations.append(
                f"Обнаружено {len(critical_findings)} критических уязвимостей. "
                "Требуется немедленное вмешательство."
            )
        
        return recommendations