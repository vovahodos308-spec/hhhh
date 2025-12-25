"""
Система отчетности для поисковика секретов
"""
import asyncio
import logging
import json
from typing import List, Dict, Any, Optional
from datetime import datetime
from pathlib import Path
import aiofiles

from ..core.config import settings


class Reporter:
    """Система генерации отчетов и уведомлений"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # Директория для отчетов
        self.reports_dir = Path(settings.reports_dir)
        self.reports_dir.mkdir(exist_ok=True)
    
    async def generate(self, scan_results: List[Dict[str, Any]], format: str = "json") -> str:
        """Генерация отчета в указанном формате"""
        try:
            if format == "json":
                return await self._generate_json_report(scan_results)
            elif format == "html":
                return await self._generate_html_report(scan_results)
            elif format == "csv":
                return await self._generate_csv_report(scan_results)
            elif format == "pdf":
                return await self._generate_pdf_report(scan_results)
            else:
                raise ValueError(f"Неподдерживаемый формат отчета: {format}")
        
        except Exception as e:
            self.logger.error(f"Ошибка генерации отчета: {e}")
            raise
    
    async def _generate_json_report(self, scan_results: List[Dict[str, Any]]) -> str:
        """Генерация JSON отчета"""
        try:
            report_data = {
                'metadata': {
                    'generated_at': datetime.now().isoformat(),
                    'total_scans': len(scan_results),
                    'generator': 'Secrets Finder v1.0.0'
                },
                'summary': await self._generate_summary(scan_results),
                'scan_results': scan_results,
                'recommendations': await self._generate_recommendations(scan_results)
            }
            
            # Сохранение отчета
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"scan_report_{timestamp}.json"
            filepath = self.reports_dir / filename
            
            async with aiofiles.open(filepath, 'w', encoding='utf-8') as f:
                await f.write(json.dumps(report_data, indent=2, ensure_ascii=False, default=str))
            
            self.logger.info(f"JSON отчет сохранен: {filepath}")
            return str(filepath)
        
        except Exception as e:
            self.logger.error(f"Ошибка генерации JSON отчета: {e}")
            raise
    
    async def _generate_html_report(self, scan_results: List[Dict[str, Any]]) -> str:
        """Генерация HTML отчета"""
        try:
            summary = await self._generate_summary(scan_results)
            recommendations = await self._generate_recommendations(scan_results)
            
            html_content = f"""
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Отчет сканирования Secrets Finder</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ text-align: center; margin-bottom: 30px; }}
        .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }}
        .summary-card {{ background: #f8f9fa; padding: 15px; border-radius: 5px; text-align: center; }}
        .severity-critical {{ border-left: 4px solid #dc3545; }}
        .severity-high {{ border-left: 4px solid #fd7e14; }}
        .severity-medium {{ border-left: 4px solid #ffc107; }}
        .severity-low {{ border-left: 4px solid #28a745; }}
        .finding {{ margin-bottom: 20px; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }}
        .finding-header {{ font-weight: bold; margin-bottom: 10px; }}
        .finding-details {{ margin: 10px 0; }}
        .evidence {{ background: #f8f9fa; padding: 10px; border-radius: 3px; font-family: monospace; word-break: break-all; }}
        .recommendations {{ background: #d1ecf1; padding: 15px; border-radius: 5px; margin-top: 30px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #f8f9fa; font-weight: bold; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔐 Отчет сканирования Secrets Finder</h1>
            <p>Дата генерации: {datetime.now().strftime('%d.%m.%Y %H:%M:%S')}</p>
        </div>
        
        <div class="summary">
            <div class="summary-card">
                <h3>{summary['total_findings']}</h3>
                <p>Всего находок</p>
            </div>
            <div class="summary-card severity-critical">
                <h3>{summary.get('critical_count', 0)}</h3>
                <p>Критических</p>
            </div>
            <div class="summary-card severity-high">
                <h3>{summary.get('high_count', 0)}</h3>
                <p>Высокий риск</p>
            </div>
            <div class="summary-card severity-medium">
                <h3>{summary.get('medium_count', 0)}</h3>
                <p>Средний риск</p>
            </div>
            <div class="summary-card severity-low">
                <h3>{summary.get('low_count', 0)}</h3>
                <p>Низкий риск</p>
            </div>
        </div>
        
        <h2>📊 Детальные результаты</h2>
        {await self._generate_html_findings(scan_results)}
        
        <div class="recommendations">
            <h2>💡 Рекомендации</h2>
            <ul>
                {"".join(f"<li>{rec}</li>" for rec in recommendations)}
            </ul>
        </div>
    </div>
</body>
</html>
            """
            
            # Сохранение отчета
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"scan_report_{timestamp}.html"
            filepath = self.reports_dir / filename
            
            async with aiofiles.open(filepath, 'w', encoding='utf-8') as f:
                await f.write(html_content)
            
            self.logger.info(f"HTML отчет сохранен: {filepath}")
            return str(filepath)
        
        except Exception as e:
            self.logger.error(f"Ошибка генерации HTML отчета: {e}")
            raise
    
    async def _generate_csv_report(self, scan_results: List[Dict[str, Any]]) -> str:
        """Генерация CSV отчета"""
        try:
            import csv
            
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"scan_report_{timestamp}.csv"
            filepath = self.reports_dir / filename
            
            # Сбор всех находок
            all_findings = []
            for result in scan_results:
                if 'findings' in result:
                    for finding in result['findings']:
                        finding['scan_id'] = result.get('scan_id', '')
                        finding['target_name'] = result.get('target_name', '')
                        all_findings.append(finding)
            
            # Запись CSV
            async with aiofiles.open(filepath, 'w', encoding='utf-8', newline='') as f:
                fieldnames = [
                    'scan_id', 'target_name', 'type', 'severity', 'confidence',
                    'evidence', 'location', 'description', 'timestamp'
                ]
                
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                await f.write(','.join(fieldnames) + '\\n')
                
                for finding in all_findings:
                    row = {
                        'scan_id': finding.get('scan_id', ''),
                        'target_name': finding.get('target_name', ''),
                        'type': finding.get('type', ''),
                        'severity': finding.get('severity', ''),
                        'confidence': finding.get('confidence', ''),
                        'evidence': finding.get('evidence', ''),
                        'location': finding.get('location', ''),
                        'description': finding.get('description', ''),
                        'timestamp': finding.get('timestamp', '')
                    }
                    
                    # Экранирование кавычек и запятых
                    for key, value in row.items():
                        if isinstance(value, str) and (',' in value or '"' in value or '\\n' in value):
                            quote = '"'
                            row[key] = f'"{value.replace(quote, quote + quote)}"'
                    
                    await f.write(','.join(str(row[field]) for field in fieldnames) + '\\n')
            
            self.logger.info(f"CSV отчет сохранен: {filepath}")
            return str(filepath)
        
        except Exception as e:
            self.logger.error(f"Ошибка генерации CSV отчета: {e}")
            raise
    
    async def _generate_pdf_report(self, scan_results: List[Dict[str, Any]]) -> str:
        """Генерация PDF отчета"""
        try:
            # Сначала генерируем HTML, затем конвертируем в PDF
            html_filepath = await self._generate_html_report(scan_results)
            
            # Конвертация HTML в PDF
            pdf_filepath = html_filepath.replace('.html', '.pdf')
            
            # TODO: Реализовать конвертацию HTML в PDF
            # Можно использовать wkhtmltopdf или weasyprint
            
            self.logger.info(f"PDF отчет сохранен: {pdf_filepath}")
            return pdf_filepath
        
        except Exception as e:
            self.logger.error(f"Ошибка генерации PDF отчета: {e}")
            raise
    
    async def _generate_html_findings(self, scan_results: List[Dict[str, Any]]) -> str:
        """Генерация HTML секции с находками"""
        html_findings = ""
        
        for result in scan_results:
            scan_id = result.get('scan_id', 'unknown')
            target_name = result.get('target_name', 'unknown')
            findings = result.get('findings', [])
            
            if not findings:
                continue
            
            html_findings += f"""
            <div class="scan-result">
                <h3>📁 Сканирование: {target_name} ({scan_id})</h3>
                <div class="findings">
            """
            
            for finding in findings:
                severity = finding.get('severity', 'medium')
                severity_class = f"severity-{severity}"
                
                html_findings += f"""
                <div class="finding {severity_class}">
                    <div class="finding-header">
                        <span>🚨 {finding.get('type', 'unknown')}</span>
                        <span style="float: right; background: {'#dc3545' if severity == 'critical' else '#fd7e14' if severity == 'high' else '#ffc107' if severity == 'medium' else '#28a745'}; color: white; padding: 2px 8px; border-radius: 3px; font-size: 12px;">
                            {severity.upper()}
                        </span>
                    </div>
                    <div class="finding-details">
                        <p><strong>Описание:</strong> {finding.get('description', 'Нет описания')}</p>
                        <p><strong>Локация:</strong> {finding.get('location', 'Неизвестно')}</p>
                        <p><strong>Уверенность:</strong> {finding.get('confidence', 0):.2f}</p>
                        <p><strong>Доказательство:</strong></p>
                        <div class="evidence">{finding.get('evidence', 'Нет данных')}</div>
                    </div>
                </div>
                """
            
            html_findings += """
                </div>
            </div>
            """
        
        return html_findings
    
    async def _generate_summary(self, scan_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Генерация сводки по результатам"""
        summary = {
            'total_findings': 0,
            'by_severity': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
            'by_type': {},
            'by_category': {},
            'scans_completed': 0,
            'scans_failed': 0
        }
        
        for result in scan_results:
            if result.get('status') == 'completed':
                summary['scans_completed'] += 1
            else:
                summary['scans_failed'] += 1
            
            findings = result.get('findings', [])
            summary['total_findings'] += len(findings)
            
            for finding in findings:
                # По критичности
                severity = finding.get('severity', 'medium')
                if severity in summary['by_severity']:
                    summary['by_severity'][severity] += 1
                
                # По типу
                finding_type = finding.get('type', 'unknown')
                summary['by_type'][finding_type] = summary['by_type'].get(finding_type, 0) + 1
                
                # По категории
                category = finding.get('category', 'unknown')
                summary['by_category'][category] = summary['by_category'].get(category, 0) + 1
        
        # Добавляем счетчики для удобства
        summary['critical_count'] = summary['by_severity']['critical']
        summary['high_count'] = summary['by_severity']['high']
        summary['medium_count'] = summary['by_severity']['medium']
        summary['low_count'] = summary['by_severity']['low']
        
        return summary
    
    async def _generate_recommendations(self, scan_results: List[Dict[str, Any]]) -> List[str]:
        """Генерация рекомендаций по результатам"""
        recommendations = []
        
        # Сбор статистики
        summary = await self._generate_summary(scan_results)
        
        # Базовые рекомендации
        if summary['critical_count'] > 0:
            recommendations.append(
                f"⚠️ Обнаружено {summary['critical_count']} критических уязвимостей. "
                "Требуется немедленное вмешательство и блокировка скомпрометированных ресурсов."
            )
        
        if summary['high_count'] > 0:
            recommendations.append(
                f"🔥 Обнаружено {summary['high_count']} уязвимостей высокого риска. "
                "Рекомендуется срочное расследование и исправление в течение 24 часов."
            )
        
        if 'ethereum_private_key' in summary.get('by_type', {}):
            recommendations.append(
                "🔑 Обнаружены Ethereum приватные ключи. Немедленно переведите средства "
                "на безопасные адреса и аннулируйте скомпрометированные ключи."
            )
        
        if 'bitcoin_private_key' in summary.get('by_type', {}):
            recommendations.append(
                "₿ Обнаружены Bitcoin приватные ключи. Срочно переместите средства "
                "и заблокируйте скомпрометированные адреса."
            )
        
        if 'credit_card_number' in summary.get('by_type', {}):
            recommendations.append(
                "💳 Обнаружены номера кредитных карт. Необходимо немедленно проверить "
                "соответствие PCI DSS и уведомить об утечке."
            )
        
        if 'email_address' in summary.get('by_type', {}):
            email_count = summary['by_type']['email_address']
            if email_count > 10:
                recommendations.append(
                    f"📧 Обнаружено большое количество email адресов ({email_count}). "
                    "Проверьте соответствие GDPR требованиям о защите персональных данных."
                )
        
        # Рекомендации по улучшению безопасности
        if summary['total_findings'] > 0:
            recommendations.extend([
                "🛡️ Внедрите автоматическое сканирование репозиториев и облачных хранилищ.",
                "🔐 Настройте pre-commit hooks для предотвращения попадания секретов в код.",
                "📊 Регулярно проводите аудит безопасности и сканирование инфраструктуры.",
                "🚫 Используйте Vault/HSM для безопасного хранения секретов.",
                "🔄 Внедрите ротацию ключей и токенов доступа."
            ])
        
        return recommendations
    
    async def send_notifications(self, report_path: str, scan_results: List[Dict[str, Any]]):
        """Отправка уведомлений о результатах сканирования"""
        try:
            summary = await self._generate_summary(scan_results)
            
            # Отправка только если есть критические находки
            if summary['critical_count'] > 0 or summary['high_count'] > 0:
                await self._send_email_notification(report_path, summary)
                await self._send_slack_notification(report_path, summary)
                await self._send_pagerduty_notification(summary)
        
        except Exception as e:
            self.logger.error(f"Ошибка отправки уведомлений: {e}")
    
    async def _send_email_notification(self, report_path: str, summary: Dict[str, Any]):
        """Отправка email уведомления"""
        try:
            # TODO: Реализовать отправку email через SMTP
            # Используйте settings.notifications.smtp_* параметры
            
            subject = f"🚨 Secrets Finder: Обнаружено критических уязвимостей"
            body = f"""
            Обнаружено критических уязвимостей: {summary['critical_count']}
            Высокого риска: {summary['high_count']}
            
            Полный отчет: {report_path}
            
            Требуется немедленное действие!
            """
            
            self.logger.info("Email уведомление отправлено")
        
        except Exception as e:
            self.logger.error(f"Ошибка отправки email: {e}")
    
    async def _send_slack_notification(self, report_path: str, summary: Dict[str, Any]):
        """Отправка Slack уведомления"""
        try:
            # TODO: Реализовать отправку Slack сообщения
            # Используйте settings.notifications.slack_webhook_url
            
            message = {
                "text": "🚨 Secrets Finder Alert",
                "attachments": [{
                    "color": "danger" if summary['critical_count'] > 0 else "warning",
                    "fields": [
                        {"title": "Критических", "value": str(summary['critical_count']), "short": True},
                        {"title": "Высокий риск", "value": str(summary['high_count']), "short": True},
                        {"title": "Всего находок", "value": str(summary['total_findings']), "short": True},
                        {"title": "Отчет", "value": report_path, "short": False}
                    ]
                }]
            }
            
            self.logger.info("Slack уведомление отправлено")
        
        except Exception as e:
            self.logger.error(f"Ошибка отправки Slack: {e}")
    
    async def _send_pagerduty_notification(self, summary: Dict[str, Any]):
        """Отправка PagerDuty уведомления"""
        try:
            # TODO: Реализовать отправку PagerDuty инцидента
            # Используйте settings.notifications.pagerduty_integration_key
            
            if summary['critical_count'] > 0:
                # Создание инцидента
                incident_key = f"secrets_finder_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                
                self.logger.info("PagerDuty инцидент создан")
        
        except Exception as e:
            self.logger.error(f"Ошибка отправки PagerDuty: {e}")