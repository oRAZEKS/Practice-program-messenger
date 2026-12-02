#!/bin/bash
# Сборка приложения для macOS: dist/SecureMessenger.app
# Рядом с SecureMessenger.app нужно положить заполненный файл .env.
set -e
cd "$(dirname "$0")"
python -m pip install -r requirements.txt pyinstaller==6.22.3
python -m PyInstaller --noconfirm --windowed --name SecureMessenger --add-data "db:db" \
  --osx-bundle-identifier ru.muiv.securemessenger main.py
echo "Готово: dist/SecureMessenger.app"
