"""
Сканер репозиториев кода (GitHub, GitLab, локальные репозитории)
Интеграция с Gitleaks и TruffleHog
"""
import asyncio
import logging
import subprocess
import json
import os
from typing import List, Dict, Any, Optional
from pathlib import Path

from ..core.config import settings


class RepoScanner:
    """Сканер репозиториев для поиска секретов в коде"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.gitleaks_path = self._find_gitleaks()
        self.trufflehog_path = self._find_trufflehog()
    
    def _find_gitleaks(self) -> Optional[str]:
        """Поиск пути к Gitleaks"""
        try:
            result = subprocess.run(['gitleaks', 'version'], 
                                   capture_output=True, 
                                   text=True, 
                                   timeout=5)
            if result.returncode == 0:
                return 'gitleaks'
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        
        # Проверяем стандартные пути
        standard_paths = [
            '/usr/local/bin/gitleaks',
            '/usr/bin/gitleaks',
            'gitleaks'
        ]
        
        for path in standard_paths:
            try:
                result = subprocess.run([path, 'version'], 
                                       capture_output=True, 
                                       text=True, 
                                       timeout=5)
                if result.returncode == 0:
                    return path
            except:
                continue
        
        self.logger.warning("Gitleaks не найден. Установите его для сканирования репозиториев.")
        return None
    
    def _find_trufflehog(self) -> Optional[str]:
        """Поиск пути к TruffleHog"""
        try:
            result = subprocess.run(['trufflehog', 'version'], 
                                   capture_output=True, 
                                   text=True, 
                                   timeout=5)
            if result.returncode == 0:
                return 'trufflehog'
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        
        # Проверяем стандартные пути
        standard_paths = [
            '/usr/local/bin/trufflehog',
            '/usr/bin/trufflehog',
            'trufflehog'
        ]
        
        for path in standard_paths:
            try:
                result = subprocess.run([path, 'version'], 
                                       capture_output=True, 
                                       text=True, 
                                       timeout=5)
                if result.returncode == 0:
                    return path
            except:
                continue
        
        self.logger.warning("TruffleHog не найден. Установите его для сканирования репозиториев.")
        return None
    
    async def scan(self, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Основной метод сканирования репозиториев"""
        results = []
        
        # Определяем цели сканирования
        repo_paths = config.get('repo_paths', [])
        github_repos = config.get('github_repos', [])
        gitlab_repos = config.get('gitlab_repos', [])
        
        # Сканирование локальных репозиториев
        for repo_path in repo_paths:
            if os.path.exists(repo_path):
                repo_results = await self._scan_local_repo(repo_path, config)
                results.extend(repo_results)
            else:
                self.logger.warning(f"Реопозиторий не найден: {repo_path}")
        
        # Сканирование GitHub репозиториев
        for repo_url in github_repos:
            repo_results = await self._scan_github_repo(repo_url, config)
            results.extend(repo_results)
        
        # Сканирование GitLab репозиториев
        for repo_url in gitlab_repos:
            repo_results = await self._scan_gitlab_repo(repo_url, config)
            results.extend(repo_results)
        
        return results
    
    async def _scan_local_repo(self, repo_path: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Сканирование локального репозитория"""
        results = []
        
        # Используем Gitleaks
        if self.gitleaks_path:
            gitleaks_results = await self._run_gitleaks(repo_path, config)
            results.extend(gitleaks_results)
        
        # Используем TruffleHog
        if self.trufflehog_path:
            trufflehog_results = await self._run_trufflehog(repo_path, config)
            results.extend(trufflehog_results)
        
        return results
    
    async def _scan_github_repo(self, repo_url: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Сканирование GitHub репозитория"""
        results = []
        
        # Клонируем репозиторий во временную директорию
        temp_dir = await self._clone_repo(repo_url)
        
        if temp_dir:
            try:
                repo_results = await self._scan_local_repo(temp_dir, config)
                results.extend(repo_results)
            finally:
                # Удаляем временную директорию
                await self._cleanup_temp_dir(temp_dir)
        
        return results
    
    async def _scan_gitlab_repo(self, repo_url: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Сканирование GitLab репозитория"""
        results = []
        
        # Клонируем репозиторий во временную директорию
        temp_dir = await self._clone_repo(repo_url)
        
        if temp_dir:
            try:
                repo_results = await self._scan_local_repo(temp_dir, config)
                results.extend(repo_results)
            finally:
                # Удаляем временную директорию
                await self._cleanup_temp_dir(temp_dir)
        
        return results
    
    async def _run_gitleaks(self, repo_path: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Запуск Gitleaks для сканирования"""
        results = []
        
        try:
            config_path = settings.scanners.gitleaks_config_path
            
            cmd = [
                self.gitleaks_path,
                'detect',
                '--source', repo_path,
                '--report-path', '/tmp/gitleaks_report.json',
                '--format', 'json'
            ]
            
            if config_path and os.path.exists(config_path):
                cmd.extend(['--config', config_path])
            
            # Запускаем в отдельном процессе
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            if process.returncode == 0 or process.returncode == 1:  # 1 означает найденные секреты
                # Читаем результаты из файла
                if os.path.exists('/tmp/gitleaks_report.json'):
                    with open('/tmp/gitleaks_report.json', 'r', encoding='utf-8') as f:
                        gitleaks_data = json.load(f)
                        
                        for finding in gitleaks_data:
                            results.append({
                                'type': finding.get('RuleID', 'unknown'),
                                'scanner': 'gitleaks',
                                'file': finding.get('File', ''),
                                'line': finding.get('StartLine', 0),
                                'secret': finding.get('Secret', ''),
                                'severity': self._map_gitleaks_severity(finding.get('RuleID', '')),
                                'description': finding.get('RuleID', 'Secret found'),
                                'location': f"{repo_path}:{finding.get('File', '')}:{finding.get('StartLine', 0)}"
                            })
                    
                    # Удаляем временный файл
                    os.remove('/tmp/gitleaks_report.json')
            
            if stderr:
                self.logger.debug(f"Gitleaks stderr: {stderr.decode()}")
        
        except Exception as e:
            self.logger.error(f"Ошибка запуска Gitleaks: {e}")
        
        return results
    
    async def _run_trufflehog(self, repo_path: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Запуск TruffleHog для сканирования"""
        results = []
        
        try:
            cmd = [
                self.trufflehog_path,
                'filesystem',
                '--directory', repo_path,
                '--json'
            ]
            
            # Запускаем в отдельном процессе
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            if stdout:
                # TruffleHog выводит JSON построчно
                for line in stdout.decode().split('\n'):
                    if line.strip():
                        try:
                            finding = json.loads(line)
                            results.append({
                                'type': finding.get('DetectorName', 'unknown'),
                                'scanner': 'trufflehog',
                                'file': finding.get('SourceMetadata', {}).get('Data', {}).get('Filesystem', {}).get('file', ''),
                                'line': finding.get('SourceMetadata', {}).get('Data', {}).get('Filesystem', {}).get('line', 0),
                                'secret': finding.get('Raw', ''),
                                'severity': self._map_trufflehog_severity(finding.get('DetectorName', '')),
                                'description': finding.get('DetectorName', 'Secret found'),
                                'location': f"{repo_path}:{finding.get('SourceMetadata', {}).get('Data', {}).get('Filesystem', {}).get('file', '')}"
                            })
                        except json.JSONDecodeError:
                            continue
            
            if stderr:
                self.logger.debug(f"TruffleHog stderr: {stderr.decode()}")
        
        except Exception as e:
            self.logger.error(f"Ошибка запуска TruffleHog: {e}")
        
        return results
    
    def _map_gitleaks_severity(self, rule_id: str) -> str:
        """Маппинг правил Gitleaks на уровни критичности"""
        critical_rules = ['ethereum-private-key', 'bitcoin-private-key', 'mnemonic-phrase']
        high_rules = ['aws-access-key', 'github-token', 'slack-token']
        
        if any(rule in rule_id.lower() for rule in critical_rules):
            return 'critical'
        elif any(rule in rule_id.lower() for rule in high_rules):
            return 'high'
        else:
            return 'medium'
    
    def _map_trufflehog_severity(self, detector_name: str) -> str:
        """Маппинг детекторов TruffleHog на уровни критичности"""
        critical_detectors = ['PrivateKey', 'Mnemonic']
        high_detectors = ['AWS', 'GitHub', 'Slack']
        
        if any(detector in detector_name for detector in critical_detectors):
            return 'critical'
        elif any(detector in detector_name for detector in high_detectors):
            return 'high'
        else:
            return 'medium'
    
    async def _clone_repo(self, repo_url: str) -> Optional[str]:
        """Клонирование репозитория во временную директорию"""
        import tempfile
        import shutil
        
        temp_dir = tempfile.mkdtemp(prefix='secrets_finder_')
        
        try:
            cmd = ['git', 'clone', '--depth', '1', repo_url, temp_dir]
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            await process.communicate()
            
            if process.returncode == 0:
                return temp_dir
            else:
                shutil.rmtree(temp_dir, ignore_errors=True)
                return None
        
        except Exception as e:
            self.logger.error(f"Ошибка клонирования репозитория {repo_url}: {e}")
            shutil.rmtree(temp_dir, ignore_errors=True)
            return None
    
    async def _cleanup_temp_dir(self, temp_dir: str):
        """Удаление временной директории"""
        import shutil
        try:
            shutil.rmtree(temp_dir, ignore_errors=True)
        except Exception as e:
            self.logger.warning(f"Не удалось удалить временную директорию {temp_dir}: {e}")


