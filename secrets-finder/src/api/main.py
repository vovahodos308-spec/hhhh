"""
FastAPI приложение для Secrets Finder
"""
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
import logging

from ..core.config import settings
from ..core.engine import SecretsFinderEngine, ScanTarget, ScanType

# Настройка логирования
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Создание FastAPI приложения
app = FastAPI(
    title="Secrets Finder API",
    description="API для поиска утечек данных и крипто-секретов",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Глобальный экземпляр движка
engine = SecretsFinderEngine()


class ScanRequest(BaseModel):
    """Модель запроса на сканирование"""
    scan_type: str = "all"
    targets: Optional[List[Dict[str, Any]]] = None
    config: Optional[Dict[str, Any]] = None


class ScanResponse(BaseModel):
    """Модель ответа сканирования"""
    scan_id: str
    status: str
    message: str


@app.get("/")
async def root():
    """Корневой endpoint"""
    return {
        "name": "Secrets Finder API",
        "version": "1.0.0",
        "status": "running"
    }


@app.get("/health")
async def health():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "database": "connected" if settings.database.host else "not configured",
        "redis": "connected" if settings.redis.host else "not configured"
    }


@app.post("/api/v1/scan", response_model=ScanResponse)
async def start_scan(request: ScanRequest):
    """Запуск сканирования"""
    try:
        # Подготовка целей сканирования
        targets = []
        
        if request.targets:
            for target_data in request.targets:
                target = ScanTarget(
                    name=target_data.get('name', 'unknown'),
                    type=ScanType[target_data.get('type', 'CLOUD').upper()],
                    config=target_data.get('config', {})
                )
                targets.append(target)
        else:
            # Используем настройки по умолчанию
            if request.scan_type in ['cloud', 'all']:
                targets.append(ScanTarget(
                    name="default_cloud_scan",
                    type=ScanType.CLOUD,
                    config={}
                ))
        
        if not targets:
            raise HTTPException(status_code=400, detail="Не указаны цели для сканирования")
        
        # Запуск сканирования в фоне
        # В реальном приложении здесь должна быть интеграция с Celery
        scan_results = await engine.scan_multiple(targets)
        
        # Генерация отчета
        report_path = await engine.generate_report(scan_results, "json")
        
        return ScanResponse(
            scan_id=scan_results[0].scan_id if scan_results else "unknown",
            status="completed",
            message=f"Сканирование завершено. Отчет: {report_path}"
        )
    
    except Exception as e:
        logger.error(f"Ошибка сканирования: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/v1/scans")
async def list_scans():
    """Список всех сканирований"""
    # TODO: Реализовать получение из БД
    return {
        "scans": [],
        "total": 0
    }


@app.get("/api/v1/scans/{scan_id}")
async def get_scan(scan_id: str):
    """Получение результатов сканирования"""
    # TODO: Реализовать получение из БД
    raise HTTPException(status_code=404, detail="Сканирование не найдено")


@app.get("/api/v1/findings")
async def list_findings(severity: Optional[str] = None, limit: int = 100):
    """Список находок"""
    # TODO: Реализовать получение из БД
    return {
        "findings": [],
        "total": 0
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)


