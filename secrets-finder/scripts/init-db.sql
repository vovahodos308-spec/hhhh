-- Инициализация базы данных Secrets Finder

-- Создание расширений
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- Таблица для хранения результатов сканирований
CREATE TABLE IF NOT EXISTS scans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_id VARCHAR(255) UNIQUE NOT NULL,
    target_name VARCHAR(255) NOT NULL,
    scan_type VARCHAR(50) NOT NULL,
    status VARCHAR(50) NOT NULL,
    start_time TIMESTAMP NOT NULL,
    end_time TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Таблица для хранения находок
CREATE TABLE IF NOT EXISTS findings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_id UUID REFERENCES scans(id) ON DELETE CASCADE,
    finding_id VARCHAR(255) NOT NULL,
    target_name VARCHAR(255) NOT NULL,
    finding_type VARCHAR(100) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    description TEXT,
    evidence TEXT,
    location TEXT NOT NULL,
    timestamp TIMESTAMP NOT NULL,
    validated BOOLEAN DEFAULT FALSE,
    false_positive BOOLEAN DEFAULT FALSE,
    metadata JSONB,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Таблица для хранения отчетов
CREATE TABLE IF NOT EXISTS reports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_id UUID REFERENCES scans(id) ON DELETE CASCADE,
    report_type VARCHAR(50) NOT NULL,
    report_path TEXT NOT NULL,
    generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    metadata JSONB
);

-- Индексы для оптимизации запросов
CREATE INDEX IF NOT EXISTS idx_scans_scan_id ON scans(scan_id);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
CREATE INDEX IF NOT EXISTS idx_scans_start_time ON scans(start_time);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_type ON findings(finding_type);
CREATE INDEX IF NOT EXISTS idx_findings_validated ON findings(validated);
CREATE INDEX IF NOT EXISTS idx_findings_false_positive ON findings(false_positive);
CREATE INDEX IF NOT EXISTS idx_findings_timestamp ON findings(timestamp);

CREATE INDEX IF NOT EXISTS idx_reports_scan_id ON reports(scan_id);
CREATE INDEX IF NOT EXISTS idx_reports_type ON reports(report_type);

-- Функция для автоматического обновления updated_at
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Триггеры для автоматического обновления updated_at
CREATE TRIGGER update_scans_updated_at BEFORE UPDATE ON scans
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_findings_updated_at BEFORE UPDATE ON findings
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- Представления для удобных запросов
CREATE OR REPLACE VIEW scan_summary AS
SELECT 
    s.id,
    s.scan_id,
    s.target_name,
    s.scan_type,
    s.status,
    s.start_time,
    s.end_time,
    COUNT(f.id) as total_findings,
    COUNT(CASE WHEN f.severity = 'critical' THEN 1 END) as critical_count,
    COUNT(CASE WHEN f.severity = 'high' THEN 1 END) as high_count,
    COUNT(CASE WHEN f.severity = 'medium' THEN 1 END) as medium_count,
    COUNT(CASE WHEN f.severity = 'low' THEN 1 END) as low_count,
    COUNT(CASE WHEN f.validated = TRUE THEN 1 END) as validated_count,
    COUNT(CASE WHEN f.false_positive = TRUE THEN 1 END) as false_positive_count
FROM scans s
LEFT JOIN findings f ON s.id = f.scan_id
GROUP BY s.id, s.scan_id, s.target_name, s.scan_type, s.status, s.start_time, s.end_time;

-- Комментарии к таблицам
COMMENT ON TABLE scans IS 'Хранит информацию о сканированиях';
COMMENT ON TABLE findings IS 'Хранит найденные уязвимости и секреты';
COMMENT ON TABLE reports IS 'Хранит информацию о сгенерированных отчетах';

COMMENT ON COLUMN findings.evidence IS 'Доказательства находки (может содержать секретные данные - должно быть зашифровано)';
COMMENT ON COLUMN findings.metadata IS 'Дополнительные метаданные находки в формате JSON';


