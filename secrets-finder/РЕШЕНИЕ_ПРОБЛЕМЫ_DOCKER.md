# Решение проблемы с Docker и кириллицей в пути

## Проблема

Ошибка: `failed to dial gRPC: header key "x-docker-expose-session-sharedkey" contains value with non-printable ASCII characters`

Эта ошибка возникает потому, что путь к проекту содержит кириллические символы:
```
C:\Users\ihorp\Desktop\еее
```

Docker Desktop на Windows не поддерживает кириллицу в путях к проектам.

## Решения

### Решение 1: Переместить проект (РЕКОМЕНДУЕТСЯ)

1. Создайте новую папку с латинскими символами:
   ```
   C:\Users\ihorp\Desktop\secrets-finder
   ```

2. Скопируйте туда все файлы проекта

3. Запустите проект из новой папки:
   ```cmd
   cd C:\Users\ihorp\Desktop\secrets-finder
   start.bat
   ```

### Решение 2: Использовать WSL2

Если у вас установлен WSL2, можно работать через него:

1. Откройте WSL2 терминал
2. Перейдите в папку проекта (через /mnt/c/...)
3. Запустите через WSL2

### Решение 3: Создать символическую ссылку

Создайте папку с латинским именем и символическую ссылку:

```cmd
mkdir C:\Projects\secrets-finder
mklink /D C:\Projects\secrets-finder C:\Users\ihorp\Desktop\еее
cd C:\Projects\secrets-finder
start.bat
```

## Быстрое решение

Самый простой способ - переименовать папку "еее" в "secrets-finder" или любую другую с латинскими буквами.

