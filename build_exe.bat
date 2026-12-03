@echo off
REM Сборка исполняемого файла main.exe (Windows). Результат: dist\main.exe
REM Рядом с main.exe нужно положить заполненный файл .env
python -m pip install -r requirements.txt pyinstaller==6.22.3
python -m PyInstaller --onefile --windowed --name main --add-data "db;db" main.py
echo Готово: dist\main.exe
