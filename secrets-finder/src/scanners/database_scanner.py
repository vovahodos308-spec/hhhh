"""
Сканер баз данных для поиска PII и конфиденциальных данных
"""
import asyncio
import logging
from typing import List, Dict, Any, Optional
import asyncpg
from sqlalchemy import create_engine, text
from sqlalchemy.pool import NullPool

from ..core.config import settings


class DatabaseScanner:
    """Сканер баз данных для поиска утечек данных"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
    
    async def scan(self, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Основной метод сканирования баз данных"""
        results = []
        
        # Определяем цели сканирования
        database_configs = config.get('databases', [])
        
        # Если не указаны конкретные БД, используем настройки по умолчанию
        if not database_configs and settings.database.host:
            database_configs = [{
                'host': settings.database.host,
                'port': settings.database.port,
                'name': settings.database.name,
                'user': settings.database.user,
                'password': settings.database.password,
                'type': 'postgresql'
            }]
        
        for db_config in database_configs:
            db_results = await self._scan_database(db_config)
            results.extend(db_results)
        
        return results
    
    async def _scan_database(self, db_config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Сканирование отдельной базы данных"""
        results = []
        
        db_type = db_config.get('type', 'postgresql').lower()
        
        try:
            if db_type == 'postgresql':
                db_results = await self._scan_postgresql(db_config)
                results.extend(db_results)
            elif db_type == 'mysql':
                db_results = await self._scan_mysql(db_config)
                results.extend(db_results)
            else:
                self.logger.warning(f"Неподдерживаемый тип БД: {db_type}")
        
        except Exception as e:
            self.logger.error(f"Ошибка сканирования БД {db_config.get('name', 'unknown')}: {e}")
        
        return results
    
    async def _scan_postgresql(self, db_config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Сканирование PostgreSQL базы данных"""
        results = []
        
        try:
            # Подключение к БД
            conn = await asyncpg.connect(
                host=db_config.get('host', 'localhost'),
                port=db_config.get('port', 5432),
                user=db_config.get('user', 'postgres'),
                password=db_config.get('password', ''),
                database=db_config.get('name', 'postgres')
            )
            
            try:
                # Получаем список всех таблиц
                tables = await conn.fetch("""
                    SELECT table_schema, table_name 
                    FROM information_schema.tables 
                    WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
                """)
                
                # Сканируем каждую таблицу
                for table in tables:
                    schema = table['table_schema']
                    table_name = table['table_name']
                    full_table_name = f"{schema}.{table_name}"
                    
                    # Получаем список колонок
                    columns = await conn.fetch("""
                        SELECT column_name, data_type 
                        FROM information_schema.columns 
                        WHERE table_schema = $1 AND table_name = $2
                    """, schema, table_name)
                    
                    # Проверяем имена колонок на предмет PII
                    for column in columns:
                        column_name = column['column_name'].lower()
                        pii_type = self._detect_pii_in_column_name(column_name)
                        
                        if pii_type:
                            results.append({
                                'type': f'pii_column_{pii_type}',
                                'database': db_config.get('name', 'unknown'),
                                'table': full_table_name,
                                'column': column['column_name'],
                                'severity': 'high' if pii_type in ['ssn', 'credit_card', 'password'] else 'medium',
                                'description': f'Обнаружена колонка с PII данными: {pii_type}',
                                'location': f"{db_config.get('name', 'unknown')}.{full_table_name}.{column['column_name']}"
                            })
                    
                    # Сканируем данные в таблице (выборочно)
                    if db_config.get('scan_data', False):
                        data_results = await self._scan_table_data(conn, full_table_name, columns)
                        results.extend(data_results)
            
            finally:
                await conn.close()
        
        except Exception as e:
            self.logger.error(f"Ошибка подключения к PostgreSQL: {e}")
        
        return results
    
    async def _scan_mysql(self, db_config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Сканирование MySQL базы данных"""
        results = []
        
        try:
            # Используем SQLAlchemy для MySQL
            connection_string = (
                f"mysql+pymysql://{db_config.get('user', 'root')}:"
                f"{db_config.get('password', '')}@"
                f"{db_config.get('host', 'localhost')}:"
                f"{db_config.get('port', 3306)}/"
                f"{db_config.get('name', 'mysql')}"
            )
            
            engine = create_engine(connection_string, poolclass=NullPool)
            
            with engine.connect() as conn:
                # Получаем список таблиц
                result = conn.execute(text("SHOW TABLES"))
                tables = [row[0] for row in result]
                
                for table_name in tables:
                    # Получаем список колонок
                    result = conn.execute(text(f"DESCRIBE `{table_name}`"))
                    columns = [{'Field': row[0], 'Type': row[1]} for row in result]
                    
                    # Проверяем имена колонок
                    for column in columns:
                        column_name = column['Field'].lower()
                        pii_type = self._detect_pii_in_column_name(column_name)
                        
                        if pii_type:
                            results.append({
                                'type': f'pii_column_{pii_type}',
                                'database': db_config.get('name', 'unknown'),
                                'table': table_name,
                                'column': column['Field'],
                                'severity': 'high' if pii_type in ['ssn', 'credit_card', 'password'] else 'medium',
                                'description': f'Обнаружена колонка с PII данными: {pii_type}',
                                'location': f"{db_config.get('name', 'unknown')}.{table_name}.{column['Field']}"
                            })
        
        except Exception as e:
            self.logger.error(f"Ошибка подключения к MySQL: {e}")
        
        return results
    
    def _detect_pii_in_column_name(self, column_name: str) -> Optional[str]:
        """Определение типа PII по имени колонки"""
        column_lower = column_name.lower()
        
        # Кредитные карты
        if any(keyword in column_lower for keyword in ['card', 'credit', 'cvv', 'cvc', 'pan']):
            return 'credit_card'
        
        # SSN / ИНН
        if any(keyword in column_lower for keyword in ['ssn', 'social', 'inn', 'tax_id']):
            return 'ssn'
        
        # Пароли
        if 'password' in column_lower or 'passwd' in column_lower:
            return 'password'
        
        # Email
        if 'email' in column_lower or 'mail' in column_lower:
            return 'email'
        
        # Телефоны
        if any(keyword in column_lower for keyword in ['phone', 'mobile', 'tel']):
            return 'phone'
        
        # Адреса
        if any(keyword in column_lower for keyword in ['address', 'street', 'city', 'zip']):
            return 'address'
        
        # Имена
        if any(keyword in column_lower for keyword in ['firstname', 'lastname', 'name', 'fio']):
            return 'name'
        
        # Дата рождения
        if any(keyword in column_lower for keyword in ['birth', 'dob', 'date_of_birth']):
            return 'date_of_birth'
        
        return None
    
    async def _scan_table_data(self, conn, table_name: str, columns: List[Dict]) -> List[Dict[str, Any]]:
        """Сканирование данных в таблице (выборочно)"""
        results = []
        
        try:
            # Берем небольшую выборку данных для анализа
            query = f"SELECT * FROM {table_name} LIMIT 100"
            rows = await conn.fetch(query)
            
            # Анализируем данные с помощью детекторов PII
            # TODO: Интегрировать с PIIDetector для более точного анализа
            
            for row in rows:
                for column in columns:
                    column_name = column['column_name']
                    value = row.get(column_name)
                    
                    if value and isinstance(value, str):
                        # Простая проверка на наличие потенциальных секретов
                        if self._looks_like_secret(value):
                            results.append({
                                'type': 'potential_secret_in_data',
                                'table': table_name,
                                'column': column_name,
                                'severity': 'medium',
                                'description': f'Обнаружены потенциальные секретные данные в {table_name}.{column_name}',
                                'location': f"{table_name}.{column_name}"
                            })
        
        except Exception as e:
            self.logger.warning(f"Ошибка сканирования данных таблицы {table_name}: {e}")
        
        return results
    
    def _looks_like_secret(self, value: str) -> bool:
        """Простая проверка на наличие секрета в значении"""
        # Проверяем длину (секреты обычно длинные)
        if len(value) < 16:
            return False
        
        # Проверяем на наличие только hex символов (приватные ключи)
        if all(c in '0123456789abcdefABCDEF' for c in value):
            if len(value) >= 64:  # Ethereum private key length
                return True
        
        # Проверяем на base64 (токены, ключи)
        import base64
        try:
            if len(value) > 20:
                base64.b64decode(value, validate=True)
                return True
        except:
            pass
        
        return False


