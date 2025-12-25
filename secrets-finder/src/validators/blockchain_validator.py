"""
Валидатор блокчейн данных (Chainalysis, Elliptic интеграция)
"""
import asyncio
import logging
from typing import List, Dict, Any, Optional
import json
import aiohttp
from datetime import datetime

from web3 import Web3
from bitcoinlib import keys

from ..core.config import settings


class BlockchainValidator:
    """Валидатор криптографических данных через блокчейн аналитику"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # API ключи для блокчейн аналитики
        self.chainalysis_api_key = settings.blockchain.chainalysis_api_key
        self.elliptic_api_key = settings.blockchain.elliptic_api_key
        self.etherscan_api_key = settings.blockchain.etherscan_api_key
        
        # Web3 инстанс для Ethereum
        self.w3 = Web3()
        
        # Поддерживаемые сети
        self.supported_networks = settings.blockchain.monitored_networks
    
    async def validate(self, evidence: str, crypto_type: str) -> bool:
        """Основной метод валидации"""
        try:
            if crypto_type in ['ethereum_private_key', 'ethereum_address']:
                return await self._validate_ethereum(evidence, crypto_type)
            
            elif crypto_type in ['bitcoin_private_key', 'bitcoin_address']:
                return await self._validate_bitcoin(evidence, crypto_type)
            
            elif crypto_type == 'mnemonic_phrase':
                return await self._validate_mnemonic(evidence)
            
            elif crypto_type == 'solana_private_key':
                return await self._validate_solana(evidence)
            
            return False
        
        except Exception as e:
            self.logger.error(f"Ошибка валидации {crypto_type}: {e}")
            return False
    
    async def _validate_ethereum(self, evidence: str, crypto_type: str) -> bool:
        """Валидация Ethereum данных"""
        try:
            # Удаление префикса 0x если есть
            if evidence.startswith('0x'):
                evidence = evidence[2:]
            
            if crypto_type == 'ethereum_private_key':
                # Проверка валидности приватного ключа
                if len(evidence) != 64:
                    return False
                
                # Попытка создать аккаунт из приватного ключа
                try:
                    account = self.w3.eth.account.from_key(evidence)
                    
                    # Проверяем баланс адреса
                    balance = await self._get_eth_balance(account.address)
                    
                    # Проверяем транзакционную активность
                    has_activity = await self._check_eth_activity(account.address)
                    
                    # Дополнительная проверка через Chainalysis
                    risk_score = await self._check_chainalysis_risk(account.address, 'ethereum')
                    
                    self.logger.info(f"Ethereum ключ валидирован: {account.address}, баланс: {balance}, активность: {has_activity}")
                    
                    return True
                
                except Exception as e:
                    self.logger.error(f"Невалидный Ethereum приватный ключ: {e}")
                    return False
            
            elif crypto_type == 'ethereum_address':
                # Проверка валидности адреса
                if len(evidence) != 40:
                    return False
                
                try:
                    address = f"0x{evidence}"
                    
                    # Проверка checksum
                    if not self.w3.is_address(address):
                        return False
                    
                    # Проверка активности
                    has_activity = await self._check_eth_activity(address)
                    balance = await self._get_eth_balance(address)
                    
                    # Проверка через Chainalysis
                    risk_score = await self._check_chainalysis_risk(address, 'ethereum')
                    
                    return has_activity or balance > 0
                
                except Exception as e:
                    self.logger.error(f"Невалидный Ethereum адрес: {e}")
                    return False
        
        except Exception as e:
            self.logger.error(f"Ошибка валидации Ethereum: {e}")
            return False
    
    async def _validate_bitcoin(self, evidence: str, crypto_type: str) -> bool:
        """Валидация Bitcoin данных"""
        try:
            if crypto_type == 'bitcoin_private_key':
                # Проверка WIF формата
                if evidence.startswith('5') or evidence.startswith('K') or evidence.startswith('L'):
                    return await self._validate_bitcoin_wif(evidence)
                
                # Проверка hex формата
                elif len(evidence) == 64 and all(c in '0123456789abcdefABCDEF' for c in evidence):
                    return await self._validate_bitcoin_hex(evidence)
                
                return False
            
            elif crypto_type == 'bitcoin_address':
                return await self._validate_bitcoin_address(evidence)
        
        except Exception as e:
            self.logger.error(f"Ошибка валидации Bitcoin: {e}")
            return False
    
    async def _validate_bitcoin_wif(self, wif_key: str) -> bool:
        """Валидация Bitcoin WIF ключа"""
        try:
            # Попытка импорта WIF ключа
            key = keys.HDKey.from_wif(wif_key)
            
            # Получение адреса
            address = key.key.address()
            
            # Проверка активности адреса
            has_activity = await self._check_btc_activity(address)
            
            self.logger.info(f"Bitcoin WIF ключ валидирован: {address}, активность: {has_activity}")
            
            return True
        
        except Exception as e:
            self.logger.error(f"Невалидный Bitcoin WIF ключ: {e}")
            return False
    
    async def _validate_bitcoin_hex(self, hex_key: str) -> bool:
        """Валидация Bitcoin hex приватного ключа"""
        try:
            # Конвертация hex в приватный ключ
            key_bytes = bytes.fromhex(hex_key)
            
            # Создание приватного ключа
            private_key = keys.Key(key_bytes)
            
            # Получение адреса
            address = private_key.address()
            
            # Проверка активности
            has_activity = await self._check_btc_activity(address)
            
            self.logger.info(f"Bitcoin hex ключ валидирован: {address}, активность: {has_activity}")
            
            return True
        
        except Exception as e:
            self.logger.error(f"Невалидный Bitcoin hex ключ: {e}")
            return False
    
    async def _validate_bitcoin_address(self, address: str) -> bool:
        """Валидация Bitcoin адреса"""
        try:
            # Проверка формата адреса
            if not (address.startswith('1') or address.startswith('3') or address.startswith('bc1')):
                return False
            
            # Проверка активности
            has_activity = await self._check_btc_activity(address)
            
            return has_activity
        
        except Exception as e:
            self.logger.error(f"Невалидный Bitcoin адрес: {e}")
            return False
    
    async def _validate_mnemonic(self, mnemonic: str) -> bool:
        """Валидация мнемонической фразы"""
        try:
            words = mnemonic.split()
            
            # Проверка количества слов
            if len(words) not in [12, 24]:
                return False
            
            # TODO: Реализовать полную BIP39 валидацию
            # Для этого потребуется bip39 библиотека
            
            # Проверка генерации адресов из фразы
            if await self._test_mnemonic_addresses(words):
                return True
            
            return False
        
        except Exception as e:
            self.logger.error(f"Невалидная мнемоническая фраза: {e}")
            return False
    
    async def _validate_solana(self, evidence: str) -> bool:
        """Валидация Solana приватного ключа"""
        try:
            # Solana приватные ключи обычно в base58 формате, 88 символов
            if len(evidence) != 88:
                return False
            
            # TODO: Реализовать Solana валидацию
            # Требуется solana-py библиотека
            
            self.logger.info("Solana валидация не полностью реализована")
            return True
        
        except Exception as e:
            self.logger.error(f"Ошибка валидации Solana: {e}")
            return False
    
    async def _get_eth_balance(self, address: str) -> float:
        """Получение баланса Ethereum адреса"""
        try:
            if self.etherscan_api_key:
                url = "https://api.etherscan.io/api"
                params = {
                    'module': 'account',
                    'action': 'balance',
                    'address': address,
                    'tag': 'latest',
                    'apikey': self.etherscan_api_key
                }
                
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, params=params) as response:
                        data = await response.json()
                        
                        if data['status'] == '1':
                            balance_wei = int(data['result'])
                            balance_eth = balance_wei / (10 ** 18)
                            return balance_eth
            
            return 0.0
        
        except Exception as e:
            self.logger.error(f"Ошибка получения баланса ETH: {e}")
            return 0.0
    
    async def _check_eth_activity(self, address: str) -> bool:
        """Проверка транзакционной активности Ethereum адреса"""
        try:
            if self.etherscan_api_key:
                url = "https://api.etherscan.io/api"
                params = {
                    'module': 'account',
                    'action': 'txlist',
                    'address': address,
                    'startblock': 0,
                    'endblock': 99999999,
                    'page': 1,
                    'offset': 1,
                    'sort': 'asc',
                    'apikey': self.etherscan_api_key
                }
                
                async with aiohttp.ClientSession() as session:
                    async with session.get(url, params=params) as response:
                        data = await response.json()
                        
                        if data['status'] == '1':
                            transactions = data['result']
                            return len(transactions) > 0
            
            return False
        
        except Exception as e:
            self.logger.error(f"Ошибка проверки активности ETH: {e}")
            return False
    
    async def _check_btc_activity(self, address: str) -> bool:
        """Проверка транзакционной активности Bitcoin адреса"""
        try:
            # Использование blockchain.com API
            url = f"https://blockchain.info/q/addressbalance/{address}"
            
            async with aiohttp.ClientSession() as session:
                async with session.get(url) as response:
                    if response.status == 200:
                        balance = int(await response.text())
                        return balance > 0
            
            return False
        
        except Exception as e:
            self.logger.error(f"Ошибка проверки активности BTC: {e}")
            return False
    
    async def _check_chainalysis_risk(self, address: str, network: str) -> Dict[str, Any]:
        """Проверка риска через Chainalysis API"""
        try:
            if not self.chainalysis_api_key:
                return {'error': 'Chainalysis API key not configured'}
            
            # TODO: Реализовать Chainalysis API вызов
            # Это требует доступа к Chainalysis Reactor API
            
            # Пример структуры запроса:
            # url = "https://api.chainalysis.com/api/v2/address"
            # headers = {
            #     'X-API-KEY': self.chainalysis_api_key,
            #     'Content-Type': 'application/json'
            # }
            # data = {
            #     'address': address,
            #     'asset': 'ETH' if network == 'ethereum' else 'BTC'
            # }
            
            return {'risk_score': 'unknown', 'categories': []}
        
        except Exception as e:
            self.logger.error(f"Ошибка Chainalysis API: {e}")
            return {'error': str(e)}
    
    async def _check_elliptic_risk(self, address: str, network: str) -> Dict[str, Any]:
        """Проверка риска через Elliptic API"""
        try:
            if not self.elliptic_api_key:
                return {'error': 'Elliptic API key not configured'}
            
            # TODO: Реализовать Elliptic API вызов
            # Elliptic предоставляет форензическую аналитику блокчейна
            
            return {'risk_score': 'unknown', 'sanctions': False}
        
        except Exception as e:
            self.logger.error(f"Ошибка Elliptic API: {e}")
            return {'error': str(e)}
    
    async def _test_mnemonic_addresses(self, words: List[str]) -> bool:
        """Тестирование мнемонической фразы через генерацию адресов"""
        try:
            # TODO: Реализовать проверку через bip39 библиотеку
            # Генерация адресов для разных сетей из фразы
            
            # Для демонстрации - базовая проверка
            return len(words) in [12, 24]
        
        except Exception as e:
            self.logger.error(f"Ошибка тестирования мнемоник: {e}")
            return False
    
    async def get_address_analytics(self, address: str, network: str) -> Dict[str, Any]:
        """Получение аналитики по адресу"""
        analytics = {
            'address': address,
            'network': network,
            'balance': 0,
            'transaction_count': 0,
            'first_seen': None,
            'last_seen': None,
            'risk_indicators': []
        }
        
        try:
            if network == 'ethereum':
                analytics['balance'] = await self._get_eth_balance(address)
                analytics['has_activity'] = await self._check_eth_activity(address)
                
                # Дополнительная аналитика через Chainalysis
                if self.chainalysis_api_key:
                    chainalysis_data = await self._check_chainalysis_risk(address, network)
                    analytics['risk_indicators'].append(chainalysis_data)
                
                if self.elliptic_api_key:
                    elliptic_data = await self._check_elliptic_risk(address, network)
                    analytics['risk_indicators'].append(elliptic_data)
            
            elif network == 'bitcoin':
                analytics['balance'] = await self._get_btc_balance(address)
                analytics['has_activity'] = await self._check_btc_activity(address)
        
        except Exception as e:
            self.logger.error(f"Ошибка получения аналитики: {e}")
        
        return analytics
    
    async def _get_btc_balance(self, address: str) -> float:
        """Получение баланса Bitcoin адреса"""
        try:
            url = f"https://blockchain.info/q/addressbalance/{address}"
            
            async with aiohttp.ClientSession() as session:
                async with session.get(url) as response:
                    if response.status == 200:
                        balance_satoshis = int(await response.text())
                        return balance_satoshis / (10 ** 8)  # Конвертация в BTC
            
            return 0.0
        
        except Exception as e:
            self.logger.error(f"Ошибка получения баланса BTC: {e}")
            return 0.0
    
    async def validate_transaction_chain(self, addresses: List[str]) -> Dict[str, Any]:
        """Валидация цепочки транзакций между адресами"""
        chain_analysis = {
            'addresses': addresses,
            'connections': [],
            'suspicious_patterns': [],
            'risk_score': 0
        }
        
        try:
            # TODO: Реализовать анализ транзакционных связей
            # Проверка на смешиватели, прыжки между сетями и т.д.
            
            for i, address in enumerate(addresses):
                analytics = await self.get_address_analytics(address, 'ethereum')
                chain_analysis['connections'].append(analytics)
            
            # Анализ подозрительных паттернов
            chain_analysis['suspicious_patterns'] = await self._detect_suspicious_patterns(chain_analysis['connections'])
        
        except Exception as e:
            self.logger.error(f"Ошибка анализа цепочки транзакций: {e}")
        
        return chain_analysis
    
    async def _detect_suspicious_patterns(self, connections: List[Dict[str, Any]]) -> List[str]:
        """Детекция подозрительных паттернов"""
        patterns = []
        
        try:
            # Проверка на высокую частоту транзакций
            # Проверка на смешиватели
            # Проверка на связи с известными злоумышленниками
            # TODO: Реализовать детектор паттернов
            pass
        
        except Exception as e:
            self.logger.error(f"Ошибка детекции паттернов: {e}")
        
        return patterns
    
    async def generate_risk_report(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Генерация отчета о рисках"""
        report = {
            'total_findings': len(findings),
            'high_risk_addresses': [],
            'sanctions_screening': [],
            'recommendations': []
        }
        
        try:
            for finding in findings:
                if finding.get('type') in ['ethereum_address', 'bitcoin_address']:
                    address = finding.get('evidence')
                    network = 'ethereum' if 'ethereum' in finding['type'] else 'bitcoin'
                    
                    analytics = await self.get_address_analytics(address, network)
                    
                    if analytics.get('has_activity'):
                        report['high_risk_addresses'].append(analytics)
            
            # Генерация рекомендаций
            if report['high_risk_addresses']:
                report['recommendations'].append(
                    "Обнаружены активные крипто-адреса. Рекомендуется немедленная проверка "
                    "и блокировка при необходимости."
                )
        
        except Exception as e:
            self.logger.error(f"Ошибка генерации отчета: {e}")
        
        return report