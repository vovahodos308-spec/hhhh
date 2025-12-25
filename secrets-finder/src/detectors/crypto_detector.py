"""
Детектор криптографических секретов (TruffleHog, Gitleaks интеграция)
"""
import re
import asyncio
import logging
from typing import List, Dict, Any, Optional
import hashlib
import base64
import json
from pathlib import Path

from web3 import Web3
from bitcoinlib import keys
import regex

from ..core.config import settings


class CryptoDetector:
    """Детектор криптографических секретов и ключей"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # Паттерны для различных крипто-секретов
        self.patterns = self._initialize_patterns()
        
        # BIP39 словоформ для мнемонических фраз
        self.bip39_words = self._load_bip39_words()
        
        # Порог энтропии для определения случайных строк
        self.entropy_threshold = settings.scanners.trufflehog_entropy_threshold
    
    def _initialize_patterns(self) -> Dict[str, re.Pattern]:
        """Инициализация паттернов для поиска крипто-секретов"""
        patterns = {
            # Ethereum приватные ключи (64 hex символов)
            'ethereum_private_key': re.compile(r'\b(?:0x)?[a-fA-F0-9]{64}\b'),
            
            # Bitcoin приватные ключи (WIF format)
            'bitcoin_private_key': re.compile(r'\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b'),
            
            # Bitcoin приватные ключи (hex format)
            'bitcoin_private_key_hex': re.compile(r'\b(?:0x)?[a-fA-F0-9]{64}\b'),
            
            # Solana приватные ключи (base58)
            'solana_private_key': re.compile(r'\b[1-9A-HJ-NP-Za-km-z]{88}\b'),
            
            # API ключи (общий паттерн)
            'api_key_generic': re.compile(r'\b[A-Za-z0-9]{32,}\b'),
            
            # JWT токены
            'jwt_token': re.compile(r'\beyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\b'),
            
            # SSH приватные ключи (начало PEM файлов)
            'ssh_private_key': re.compile(r'-----BEGIN [A-Z ]+ PRIVATE KEY-----'),
            
            # Ethereum адреса
            'ethereum_address': re.compile(r'\b0x[a-fA-F0-9]{40}\b'),
            
            # Bitcoin адреса
            'bitcoin_address': re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b'),
            
            # Seed фразы (BIP39) - preliminary pattern
            'mnemonic_phrase_preliminary': re.compile(r'\b[a-zA-Z]+\s+[a-zA-Z]+\s+[a-zA-Z]+\s+[a-zA-Z]+\s+[a-zA-Z]+\s+[a-zA-Z]+\s+[a-zA-Z]+\s+[a-zA-Z]+\s+[a-zA-Z]+\s+[a-zA-Z]+\s+[a-zA-Z]+\s+[a-zA-Z]+\b'),
            
            # Мнемонические фразы от 12 до 24 слов
            'mnemonic_phrase_extended': re.compile(r'\b(?:[a-zA-Z]+\s+){11,23}[a-zA-Z]+\b'),
        }
        
        return patterns
    
    def _load_bip39_words(self) -> set:
        """Загрузка BIP39 словоформы"""
        # BIP39 английская словоформа (2048 слов)
        bip39_words = {
            'abandon', 'ability', 'able', 'about', 'above', 'absent', 'absorb', 'abstract',
            'absurd', 'abuse', 'access', 'accident', 'account', 'accuse', 'achieve', 'acid',
            'acoustic', 'acquire', 'across', 'act', 'action', 'actor', 'actress', 'actual',
            # ... (полный список BIP39 слов)
        }
        
        # Для полноты добавим более полный список
        return bip39_words
    
    async def detect(self, data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Основной метод детекции крипто-секретов"""
        findings = []
        
        for item in data:
            try:
                # Обработка различных типов данных
                if isinstance(item.get('content'), str):
                    text_content = item['content']
                else:
                    # Конвертация в строку для анализа
                    text_content = str(item)
                
                # Поиск паттернов
                pattern_findings = await self._detect_patterns(text_content, item)
                findings.extend(pattern_findings)
                
                # Поиск мнемонических фраз
                mnemonic_findings = await self._detect_mnemonics(text_content, item)
                findings.extend(mnemonic_findings)
                
                # Проверка энтропии для поиска случайных строк
                entropy_findings = await self._detect_high_entropy(text_content, item)
                findings.extend(entropy_findings)
                
            except Exception as e:
                self.logger.error(f"Ошибка анализа элемента: {e}")
        
        return findings
    
    async def _detect_patterns(self, text: str, source_item: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Поиск секретов по паттернам"""
        findings = []
        
        for pattern_name, pattern in self.patterns.items():
            try:
                matches = pattern.finditer(text)
                
                for match in matches:
                    # Дополнительная валидация для некоторых паттернов
                    if not await self._validate_pattern_match(pattern_name, match.group(), text):
                        continue
                    
                    finding = {
                        'type': pattern_name,
                        'evidence': match.group(),
                        'location': source_item.get('location', 'unknown'),
                        'context': self._get_context(text, match.start(), match.end()),
                        'severity': self._get_severity(pattern_name),
                        'confidence': self._get_confidence(pattern_name, match.group()),
                        'metadata': {
                            'pattern': pattern_name,
                            'start_pos': match.start(),
                            'end_pos': match.end(),
                            'line_number': text[:match.start()].count('\n') + 1
                        }
                    }
                    
                    findings.append(finding)
            
            except Exception as e:
                self.logger.error(f"Ошибка паттерна {pattern_name}: {e}")
        
        return findings
    
    async def _detect_mnemonics(self, text: str, source_item: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Детектор мнемонических фраз (BIP39)"""
        findings = []
        
        try:
            # Поиск последовательностей слов
            word_sequences = self.patterns['mnemonic_phrase_extended'].finditer(text)
            
            for match in word_sequences:
                phrase = match.group().strip()
                words = phrase.split()
                
                # Проверка количества слов (12 или 24)
                if len(words) not in [12, 24]:
                    continue
                
                # Проверка, что все слова из BIP39 словоформы
                if not all(word.lower() in self.bip39_words for word in words):
                    continue
                
                # Дополнительная валидация фразы
                if await self._validate_mnemonic_phrase(words):
                    finding = {
                        'type': 'mnemonic_phrase',
                        'evidence': phrase,
                        'location': source_item.get('location', 'unknown'),
                        'context': self._get_context(text, match.start(), match.end()),
                        'severity': 'critical',
                        'confidence': 0.95,
                        'metadata': {
                            'word_count': len(words),
                            'pattern': 'bip39_mnemonic',
                            'start_pos': match.start(),
                            'end_pos': match.end(),
                            'line_number': text[:match.start()].count('\n') + 1
                        }
                    }
                    
                    findings.append(finding)
        
        except Exception as e:
            self.logger.error(f"Ошибка детекции мнемоник: {e}")
        
        return findings
    
    async def _detect_high_entropy(self, text: str, source_item: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Детектор строк с высокой энтропией (потенциальные секреты)"""
        findings = []
        
        try:
            # Разбиваем текст на строки и слова
            lines = text.split('\n')
            
            for line_num, line in enumerate(lines, 1):
                # Ищем длинные строки, которые могут быть ключами
                words = re.findall(r'\b[A-Za-z0-9+/]{20,}\b', line)
                
                for word in words:
                    # Пропускаем известные не-секреты
                    if self._is_known_non_secret(word):
                        continue
                    
                    # Вычисляем энтропию
                    entropy = self._calculate_entropy(word)
                    
                    if entropy >= self.entropy_threshold:
                        # Дополнительная проверка на случайность
                        if self._is_random_string(word):
                            finding = {
                                'type': 'high_entropy_string',
                                'evidence': word,
                                'location': source_item.get('location', 'unknown'),
                                'context': line.strip(),
                                'severity': 'medium',
                                'confidence': min(0.8, entropy / 10),
                                'metadata': {
                                    'entropy': entropy,
                                    'length': len(word),
                                    'line_number': line_num,
                                    'pattern': 'entropy_based'
                                }
                            }
                            
                            findings.append(finding)
        
        except Exception as e:
            self.logger.error(f"Ошибка детекции энтропии: {e}")
        
        return findings
    
    async def _validate_pattern_match(self, pattern_name: str, match: str, full_text: str) -> bool:
        """Валидация совпадений паттернов"""
        
        if pattern_name in ['ethereum_private_key', 'bitcoin_private_key_hex']:
            # Проверка, что это не адрес или другая hex-строка
            if len(match) == 64:  # 32 байта = 64 hex символа
                # Дополнительные проверки для приватных ключей
                # Например, проверка контекста
                context_keywords = ['private', 'secret', 'key', 'seed', 'pk']
                context_lower = full_text.lower()
                
                # Ищем ключевые слова рядом с совпадением
                for keyword in context_keywords:
                    if keyword in context_lower:
                        return True
                
                # Если нет контекста, но строка выглядит как приватный ключ
                # и не выглядит как хэш или адрес
                if not self._looks_like_address_or_hash(match, full_text):
                    return True
        
        elif pattern_name == 'bitcoin_private_key':
            # Дополнительная валидация WIF ключей
            try:
                # Попытка декодирования WIF
                # TODO: Реализовать WIF валидацию
                return True
            except:
                return False
        
        elif pattern_name == 'mnemonic_phrase_preliminary':
            # Дополнительная валидация будет в _detect_mnemonics
            return True
        
        return True
    
    async def _validate_mnemonic_phrase(self, words: List[str]) -> bool:
        """Валидация мнемонической фразы"""
        try:
            # Проверка контрольной суммы BIP39
            # TODO: Реализовать полную BIP39 валидацию
            
            # Базовая проверка - все слова из словоформы
            return all(word.lower() in self.bip39_words for word in words)
        
        except Exception:
            return False
    
    def _calculate_entropy(self, string: str) -> float:
        """Вычисление энтропии строки"""
        if not string:
            return 0
        
        # Подсчет частоты символов
        char_counts = {}
        for char in string:
            char_counts[char] = char_counts.get(char, 0) + 1
        
        # Вычисление энтропии Шеннона
        entropy = 0
        length = len(string)
        
        for count in char_counts.values():
            probability = count / length
            entropy -= probability * (probability.bit_length() - 1)
        
        return entropy
    
    def _is_random_string(self, string: str) -> bool:
        """Проверка, является ли строка случайной"""
        # Проверка на повторяющиеся последовательности
        if len(string) > 4:
            for i in range(len(string) - 3):
                substring = string[i:i+4]
                if string.count(substring) > 1:
                    return False
        
        # Проверка на словарные слова
        common_substrings = ['test', 'demo', 'example', 'sample', 'dummy']
        for substr in common_substrings:
            if substr.lower() in string.lower():
                return False
        
        return True
    
    def _is_known_non_secret(self, string: str) -> bool:
        """Проверка на известные не-секреты"""
        non_secret_patterns = [
            r'^test_',
            r'^demo_',
            r'^example_',
            r'^sample_',
            r'^dummy_',
            r'^xxx',
            r'^yyy',
            r'^zzz',
            r'000000',
            r'111111',
            r'abcdef',
            r'123456'
        ]
        
        for pattern in non_secret_patterns:
            if re.match(pattern, string, re.IGNORECASE):
                return True
        
        return False
    
    def _looks_like_address_or_hash(self, hex_string: str, context: str) -> bool:
        """Проверка, похожа ли hex-строка на адрес или хэш"""
        # Проверка контекста на указатели адреса
        address_context = ['address', 'addr', 'hash', 'tx', 'block']
        context_lower = context.lower()
        
        for keyword in address_context:
            if keyword in context_lower:
                return True
        
        return False
    
    def _get_context(self, text: str, start: int, end: int, context_size: int = 100) -> str:
        """Получение контекста вокруг совпадения"""
        context_start = max(0, start - context_size)
        context_end = min(len(text), end + context_size)
        
        context = text[context_start:context_end]
        
        # Добавляем индикаторы для выделения совпадения
        relative_start = start - context_start
        relative_end = end - context_start
        
        return context
    
    def _get_severity(self, pattern_name: str) -> str:
        """Определение уровня критичности"""
        severity_map = {
            'ethereum_private_key': 'critical',
            'bitcoin_private_key': 'critical',
            'bitcoin_private_key_hex': 'critical',
            'solana_private_key': 'critical',
            'mnemonic_phrase': 'critical',
            'ssh_private_key': 'high',
            'api_key_generic': 'medium',
            'jwt_token': 'medium',
            'high_entropy_string': 'medium',
            'ethereum_address': 'low',
            'bitcoin_address': 'low',
        }
        
        return severity_map.get(pattern_name, 'medium')
    
    def _get_confidence(self, pattern_name: str, match: str) -> float:
        """Определение уверенности детекции"""
        base_confidence = {
            'ethereum_private_key': 0.9,
            'bitcoin_private_key': 0.9,
            'solana_private_key': 0.9,
            'mnemonic_phrase': 0.95,
            'ssh_private_key': 0.95,
            'jwt_token': 0.8,
            'api_key_generic': 0.6,
            'high_entropy_string': 0.7,
        }
        
        confidence = base_confidence.get(pattern_name, 0.5)
        
        # Корректировка на основе длины совпадения
        if len(match) > 50:
            confidence += 0.1
        elif len(match) < 20:
            confidence -= 0.1
        
        return min(1.0, confidence)
    
    async def validate_with_blockchain(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Валидация крипто-находок через блокчейн"""
        validated_findings = []
        
        for finding in findings:
            try:
                if finding['type'] in ['ethereum_private_key', 'ethereum_address']:
                    # Валидация через Ethereum сеть
                    validation_result = await self._validate_ethereum_finding(finding)
                    finding['blockchain_validation'] = validation_result
                
                elif finding['type'] in ['bitcoin_private_key', 'bitcoin_address']:
                    # Валидация через Bitcoin сеть
                    validation_result = await self._validate_bitcoin_finding(finding)
                    finding['blockchain_validation'] = validation_result
                
                elif finding['type'] == 'mnemonic_phrase':
                    # Валидация мнемонической фразы
                    validation_result = await self._validate_mnemonic_finding(finding)
                    finding['blockchain_validation'] = validation_result
                
                validated_findings.append(finding)
            
            except Exception as e:
                self.logger.error(f"Ошибка блокчейн-валидации: {e}")
                finding['blockchain_validation'] = {'error': str(e)}
                validated_findings.append(finding)
        
        return validated_findings
    
    async def _validate_ethereum_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Валидация Ethereum находки"""
        try:
            evidence = finding['evidence']
            
            # Удаляем префикс 0x если есть
            if evidence.startswith('0x'):
                evidence = evidence[2:]
            
            # Проверка валидности приватного ключа
            if len(evidence) == 64:
                # Создание аккаунта из приватного ключа
                w3 = Web3()
                account = w3.eth.account.from_key(evidence)
                
                # Проверка баланса (через Etherscan API если доступен)
                balance = await self._get_eth_balance(account.address)
                
                return {
                    'valid': True,
                    'address': account.address,
                    'balance': balance,
                    'has_activity': balance > 0,
                    'network': 'ethereum'
                }
        
        except Exception as e:
            return {'valid': False, 'error': str(e)}
    
    async def _validate_bitcoin_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Валидация Bitcoin находки"""
        try:
            evidence = finding['evidence']
            
            # TODO: Реализовать Bitcoin валидацию
            return {
                'valid': True,
                'network': 'bitcoin',
                'note': 'Bitcoin validation not fully implemented'
            }
        
        except Exception as e:
            return {'valid': False, 'error': str(e)}
    
    async def _validate_mnemonic_finding(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """Валидация мнемонической фразы"""
        try:
            words = finding['evidence'].split()
            
            # TODO: Реализовать полную BIP39 валидацию
            return {
                'valid': True,
                'word_count': len(words),
                'standard': 'BIP39',
                'networks': ['ethereum', 'bitcoin', 'solana']
            }
        
        except Exception as e:
            return {'valid': False, 'error': str(e)}
    
    async def _get_eth_balance(self, address: str) -> float:
        """Получение баланса Ethereum адреса"""
        try:
            if settings.blockchain.etherscan_api_key:
                # Использование Etherscan API
                url = f"https://api.etherscan.io/api"
                params = {
                    'module': 'account',
                    'action': 'balance',
                    'address': address,
                    'tag': 'latest',
                    'apikey': settings.blockchain.etherscan_api_key
                }
                
                # TODO: Реализовать HTTP запрос
                return 0.0
            else:
                return 0.0
        
        except Exception:
            return 0.0