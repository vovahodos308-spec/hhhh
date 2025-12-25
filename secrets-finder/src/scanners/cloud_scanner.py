"""
Сканер облачных хранилищ (Open Raven, CloudBrute интеграция)
"""
import asyncio
import logging
from typing import List, Dict, Any, Optional
import boto3
from azure.storage.blob import BlobServiceClient
from google.cloud import storage as gcs

from ..core.config import settings


class CloudScanner:
    """Сканер облачных хранилищ для поиска утечек данных"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.aws_client = None
        self.azure_client = None
        self.gcp_client = None
        
        self._initialize_clients()
    
    def _initialize_clients(self):
        """Инициализация клиентов облачных провайдеров"""
        try:
            # AWS S3
            if settings.cloud.aws_access_key_id and settings.cloud.aws_secret_access_key:
                self.aws_client = boto3.client(
                    's3',
                    aws_access_key_id=settings.cloud.aws_access_key_id,
                    aws_secret_access_key=settings.cloud.aws_secret_access_key,
                    region_name=settings.cloud.aws_region
                )
                self.logger.info("AWS S3 клиент инициализирован")
            
            # Azure Blob Storage
            if settings.cloud.azure_storage_connection_string:
                self.azure_client = BlobServiceClient.from_connection_string(
                    settings.cloud.azure_storage_connection_string
                )
                self.logger.info("Azure Blob клиент инициализирован")
            
            # GCP Cloud Storage
            if settings.cloud.gcp_service_account_path:
                self.gcp_client = gcs.Client.from_service_account_json(
                    settings.cloud.gcp_service_account_path
                )
                self.logger.info("GCP Storage клиент инициализирован")
                
        except Exception as e:
            self.logger.error(f"Ошибка инициализации облачных клиентов: {e}")
    
    async def scan(self, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Основной метод сканирования"""
        results = []
        
        # Определяем, какие облачные провайдеры сканировать
        providers = config.get('providers', ['aws', 'azure', 'gcp'])
        
        if 'aws' in providers and self.aws_client:
            aws_results = await self._scan_aws_s3(config.get('aws', {}))
            results.extend(aws_results)
        
        if 'azure' in providers and self.azure_client:
            azure_results = await self._scan_azure_blobs(config.get('azure', {}))
            results.extend(azure_results)
        
        if 'gcp' in providers and self.gcp_client:
            gcp_results = await self._scan_gcp_storage(config.get('gcp', {}))
            results.extend(gcp_results)
        
        # CloudBrute интеграция для поиска открытых бакетов
        if config.get('cloudbrute_enabled', False):
            brute_results = await self._cloudbrute_scan(config.get('cloudbrute', {}))
            results.extend(brute_results)
        
        # Open Raven интеграция
        if settings.scanners.openraven_api_key:
            openraven_results = await self._openraven_scan(config)
            results.extend(openraven_results)
        
        return results
    
    async def _scan_aws_s3(self, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Сканирование AWS S3 бакетов"""
        results = []
        
        try:
            # Получаем список всех бакетов
            response = self.aws_client.list_buckets()
            buckets = response['Buckets']
            
            target_buckets = config.get('bucket_names', [])
            scan_all = not target_buckets
            
            for bucket in buckets:
                bucket_name = bucket['Name']
                
                if scan_all or bucket_name in target_buckets:
                    bucket_results = await self._scan_s3_bucket(bucket_name)
                    results.extend(bucket_results)
        
        except Exception as e:
            self.logger.error(f"Ошибка сканирования AWS S3: {e}")
        
        return results
    
    async def _scan_s3_bucket(self, bucket_name: str) -> List[Dict[str, Any]]:
        """Сканирование отдельного S3 бакета"""
        results = []
        
        try:
            # Проверяем публичность бакета
            is_public = await self._check_bucket_publicity(bucket_name)
            
            if is_public:
                results.append({
                    'type': 'public_bucket',
                    'provider': 'aws',
                    'bucket': bucket_name,
                    'severity': 'high',
                    'description': f'Публичный S3 бакет: {bucket_name}',
                    'location': f's3://{bucket_name}'
                })
            
            # Сканируем объекты в бакете
            paginator = self.aws_client.get_paginator('list_objects_v2')
            pages = paginator.paginate(Bucket=bucket_name)
            
            async for page in pages:
                if 'Contents' in page:
                    for obj in page['Contents']:
                        object_results = await self._scan_s3_object(bucket_name, obj)
                        results.extend(object_results)
        
        except Exception as e:
            self.logger.error(f"Ошибка сканирования бакета {bucket_name}: {e}")
        
        return results
    
    async def _scan_s3_object(self, bucket_name: str, obj: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Сканирование отдельного S3 объекта"""
        results = []
        key = obj['Key']
        size = obj['Size']
        
        try:
            # Проверяем расширение файла
            suspicious_extensions = ['.key', '.pem', '.p12', '.pfx', '.db', '.sql', '.dump']
            
            for ext in suspicious_extensions:
                if key.lower().endswith(ext):
                    results.append({
                        'type': 'suspicious_file',
                        'provider': 'aws',
                        'bucket': bucket_name,
                        'key': key,
                        'size': size,
                        'severity': 'medium',
                        'description': f'Подозрительный файл в S3: {key}',
                        'location': f's3://{bucket_name}/{key}'
                    })
                    break
            
            # Анализируем имя файла на предмет конфиденциальности
            sensitive_keywords = ['password', 'secret', 'key', 'token', 'credential', 'backup', 'dump']
            
            for keyword in sensitive_keywords:
                if keyword.lower() in key.lower():
                    results.append({
                        'type': 'sensitive_filename',
                        'provider': 'aws',
                        'bucket': bucket_name,
                        'key': key,
                        'severity': 'medium',
                        'description': f'Файл с чувствительным названием: {key}',
                        'location': f's3://{bucket_name}/{key}'
                    })
                    break
        
        except Exception as e:
            self.logger.error(f"Ошибка сканирования объекта {key}: {e}")
        
        return results
    
    async def _check_bucket_publicity(self, bucket_name: str) -> bool:
        """Проверка публичности S3 бакета"""
        try:
            # Проверяем блокировки публичного доступа
            response = self.aws_client.get_public_access_block(Bucket=bucket_name)
            block_public_acls = response['PublicAccessBlockConfiguration']['BlockPublicAcls']
            block_public_policy = response['PublicAccessBlockConfiguration']['BlockPublicPolicy']
            
            if block_public_acls and block_public_policy:
                return False
            
            # Проверяем политику бакета
            try:
                policy = self.aws_client.get_bucket_policy(Bucket=bucket_name)
                # TODO: Анализ политики на предмет публичного доступа
                return True
            except:
                pass
            
            # Проверяем ACL
            try:
                acl = self.aws_client.get_bucket_acl(Bucket=bucket_name)
                # TODO: Анализ ACL на предмет публичного доступа
                return True
            except:
                pass
        
        except Exception as e:
            self.logger.warning(f"Не удалось проверить публичность бакета {bucket_name}: {e}")
        
        return False
    
    async def _scan_azure_blobs(self, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Сканирование Azure Blob Storage"""
        results = []
        
        try:
            # Получаем список контейнеров
            containers = self.azure_client.list_containers()
            
            target_containers = config.get('container_names', [])
            scan_all = not target_containers
            
            async for container in containers:
                container_name = container.name
                
                if scan_all or container_name in target_containers:
                    container_results = await self._scan_azure_container(container_name)
                    results.extend(container_results)
        
        except Exception as e:
            self.logger.error(f"Ошибка сканирования Azure Blobs: {e}")
        
        return results
    
    async def _scan_azure_container(self, container_name: str) -> List[Dict[str, Any]]:
        """Сканирование отдельного Azure контейнера"""
        results = []
        
        try:
            container_client = self.azure_client.get_container_client(container_name)
            blobs = container_client.list_blobs()
            
            async for blob in blobs:
                blob_results = await self._scan_azure_blob(container_name, blob)
                results.extend(blob_results)
        
        except Exception as e:
            self.logger.error(f"Ошибка сканирования контейнера {container_name}: {e}")
        
        return results
    
    async def _scan_azure_blob(self, container_name: str, blob) -> List[Dict[str, Any]]:
        """Сканирование отдельного Azure blob"""
        results = []
        
        try:
            # Аналогично S3 - проверяем расширение и имя файла
            suspicious_extensions = ['.key', '.pem', '.p12', '.pfx', '.db', '.sql', '.dump']
            sensitive_keywords = ['password', 'secret', 'key', 'token', 'credential', 'backup', 'dump']
            
            for ext in suspicious_extensions:
                if blob.name.lower().endswith(ext):
                    results.append({
                        'type': 'suspicious_file',
                        'provider': 'azure',
                        'container': container_name,
                        'blob': blob.name,
                        'size': blob.size,
                        'severity': 'medium',
                        'description': f'Подозрительный файл в Azure: {blob.name}',
                        'location': f'azure://{container_name}/{blob.name}'
                    })
                    break
            
            for keyword in sensitive_keywords:
                if keyword.lower() in blob.name.lower():
                    results.append({
                        'type': 'sensitive_filename',
                        'provider': 'azure',
                        'container': container_name,
                        'blob': blob.name,
                        'severity': 'medium',
                        'description': f'Файл с чувствительным названием в Azure: {blob.name}',
                        'location': f'azure://{container_name}/{blob.name}'
                    })
                    break
        
        except Exception as e:
            self.logger.error(f"Ошибка сканирования blob {blob.name}: {e}")
        
        return results
    
    async def _scan_gcp_storage(self, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Сканирование GCP Cloud Storage"""
        results = []
        
        try:
            buckets = self.gcp_client.list_buckets()
            
            target_buckets = config.get('bucket_names', [])
            scan_all = not target_buckets
            
            for bucket in buckets:
                if scan_all or bucket.name in target_buckets:
                    bucket_results = await self._scan_gcp_bucket(bucket)
                    results.extend(bucket_results)
        
        except Exception as e:
            self.logger.error(f"Ошибка сканирования GCP Storage: {e}")
        
        return results
    
    async def _scan_gcp_bucket(self, bucket) -> List[Dict[str, Any]]:
        """Сканирование отдельного GCP бакета"""
        results = []
        
        try:
            blobs = bucket.list_blobs()
            
            for blob in blobs:
                blob_results = await self._scan_gcp_blob(bucket.name, blob)
                results.extend(blob_results)
        
        except Exception as e:
            self.logger.error(f"Ошибка сканирования GCP бакета {bucket.name}: {e}")
        
        return results
    
    async def _scan_gcp_blob(self, bucket_name: str, blob) -> List[Dict[str, Any]]:
        """Сканирование отдельного GCP blob"""
        results = []
        
        try:
            suspicious_extensions = ['.key', '.pem', '.p12', '.pfx', '.db', '.sql', '.dump']
            sensitive_keywords = ['password', 'secret', 'key', 'token', 'credential', 'backup', 'dump']
            
            for ext in suspicious_extensions:
                if blob.name.lower().endswith(ext):
                    results.append({
                        'type': 'suspicious_file',
                        'provider': 'gcp',
                        'bucket': bucket_name,
                        'blob': blob.name,
                        'size': blob.size,
                        'severity': 'medium',
                        'description': f'Подозрительный файл в GCP: {blob.name}',
                        'location': f'gs://{bucket_name}/{blob.name}'
                    })
                    break
            
            for keyword in sensitive_keywords:
                if keyword.lower() in blob.name.lower():
                    results.append({
                        'type': 'sensitive_filename',
                        'provider': 'gcp',
                        'bucket': bucket_name,
                        'blob': blob.name,
                        'severity': 'medium',
                        'description': f'Файл с чувствительным названием в GCP: {blob.name}',
                        'location': f'gs://{bucket_name}/{blob.name}'
                    })
                    break
        
        except Exception as e:
            self.logger.error(f"Ошибка сканирования GCP blob {blob.name}: {e}")
        
        return results
    
    async def _cloudbrute_scan(self, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Интеграция с CloudBrute для поиска открытых хранилищ"""
        results = []
        
        try:
            # TODO: Реализовать интеграцию с CloudBrute API
            # Это требует установления партнерских отношений с CloudBrute
            # или использования их открытых инструментов
            
            target_domains = config.get('domains', [])
            
            for domain in target_domains:
                # Поиск открытых S3 бакетов
                s3_results = await self._find_open_s3_buckets(domain)
                results.extend(s3_results)
                
                # Поиск открытых Azure контейнеров
                azure_results = await self._find_open_azure_containers(domain)
                results.extend(azure_results)
        
        except Exception as e:
            self.logger.error(f"Ошибка CloudBrute сканирования: {e}")
        
        return results
    
    async def _find_open_s3_buckets(self, domain: str) -> List[Dict[str, Any]]:
        """Поиск открытых S3 бакетов для домена"""
        results = []
        
        # Генерация возможных имен бакетов на основе домена
        bucket_variants = [
            f"{domain.replace('.', '-')}",
            f"{domain.replace('.', '-')}-backup",
            f"{domain.replace('.', '-')}-logs",
            f"{domain.replace('.', '-')}-data",
            f"{domain.replace('.', '-')}-assets",
            f"www-{domain.replace('.', '-')}",
            f"cdn-{domain.replace('.', '-')}",
        ]
        
        for bucket_name in bucket_variants:
            try:
                # Проверяем существование и доступность бакета
                response = self.aws_client.head_bucket(Bucket=bucket_name)
                
                # Если бакет существует, проверяем публичность
                is_public = await self._check_bucket_publicity(bucket_name)
                
                if is_public:
                    results.append({
                        'type': 'open_bucket_found',
                        'provider': 'aws',
                        'bucket': bucket_name,
                        'domain': domain,
                        'severity': 'high',
                        'description': f'Найден открытый S3 бакет: {bucket_name}',
                        'location': f's3://{bucket_name}'
                    })
            
            except Exception:
                # Бакет не существует или недоступен
                continue
        
        return results
    
    async def _find_open_azure_containers(self, domain: str) -> List[Dict[str, Any]]:
        """Поиск открытых Azure контейнеров для домена"""
        results = []
        
        # Генерация возможных имен контейнеров
        container_variants = [
            f"{domain.replace('.', '-')}",
            f"{domain.replace('.', '-')}-backup",
            f"{domain.replace('.', '-')}-logs",
            f"{domain.replace('.', '-')}-data",
            f"www-{domain.replace('.', '-')}",
            f"cdn-{domain.replace('.', '-')}",
        ]
        
        for container_name in container_variants:
            try:
                # TODO: Реализовать проверку открытых Azure контейнеров
                # Это требует дополнительного исследования Azure API
                
                pass
            
            except Exception:
                continue
        
        return results
    
    async def _openraven_scan(self, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Интеграция с Open Raven для комплексного поиска PII"""
        results = []
        
        try:
            # TODO: Реализовать интеграцию с Open Raven API
            # Open Raven предоставляет комплексное решение для поиска PII в облаках
            
            pass
        
        except Exception as e:
            self.logger.error(f"Ошибка Open Raven сканирования: {e}")
        
        return results