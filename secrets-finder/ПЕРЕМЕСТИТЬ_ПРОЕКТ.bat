@echo off
REM Скрипт для перемещения проекта в папку с латинскими символами
echo ========================================
echo   Перемещение проекта
echo ========================================
echo.
echo ПРОБЛЕМА: Docker не работает с кириллицей в пути
echo Текущий путь: %CD%
echo.
echo РЕШЕНИЕ: Переместить проект в папку с латинскими символами
echo.

set "NEW_PATH=C:\Users\ihorp\Desktop\secrets-finder"

echo Создаю новую папку: %NEW_PATH%
if not exist "%NEW_PATH%" (
    mkdir "%NEW_PATH%"
    echo Папка создана.
) else (
    echo Папка уже существует.
)

echo.
echo Копирую файлы проекта...
echo.

REM Копирование всех файлов кроме некоторых
xcopy /E /I /Y /EXCLUDE:exclude.txt "%CD%" "%NEW_PATH%" >nul 2>&1

if %errorlevel% equ 0 (
    echo.
    echo ========================================
    echo   Проект успешно скопирован!
    echo ========================================
    echo.
    echo Новая папка: %NEW_PATH%
    echo.
    echo Перейдите в новую папку и запустите start.bat
    echo.
    echo Команда:
    echo   cd "%NEW_PATH%"
    echo   start.bat
    echo.
) else (
    echo.
    echo ОШИБКА при копировании файлов.
    echo Попробуйте скопировать вручную.
    echo.
)

pause

