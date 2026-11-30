-- =====================================================================
-- Начальные данные: роли, права, матрица доступа, настройки, DLP-правила.
-- Тестовые пользователи создаются командой `python main.py --init-db`,
-- так как хеш пароля вычисляется в приложении (Argon2id).
-- =====================================================================

INSERT INTO roles (code, name) VALUES
    ('admin',    'Администратор'),
    ('security', 'Специалист по ИБ'),
    ('employee', 'Сотрудник')
ON CONFLICT (code) DO NOTHING;

INSERT INTO permissions (code, description) VALUES
    ('msg.send',         'Отправка сообщений и файлов'),
    ('msg.read',         'Чтение входящих сообщений'),
    ('profile.view',     'Личный кабинет и смена пароля'),
    ('complaint.create', 'Жалоба на подозрительное сообщение'),
    ('users.manage',     'Управление пользователями и инвайт-кодами'),
    ('groups.manage',    'Управление групповыми чатами'),
    ('settings.manage',  'Настройки безопасности модуля'),
    ('dlp.manage',       'Управление DLP-правилами'),
    ('audit.view',       'Просмотр журнала аудита'),
    ('incidents.manage', 'Работа с инцидентами'),
    ('reports.users',    'Отчёты по пользователям'),
    ('reports.security', 'Отчёты по нарушениям и инцидентам')
ON CONFLICT (code) DO NOTHING;

-- Матрица доступа (см. таблицу 1.10 отчёта)
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r JOIN permissions p ON
    (r.code = 'admin'    AND p.code IN ('msg.send','msg.read','profile.view','users.manage',
                                         'groups.manage','settings.manage','reports.users'))
 OR (r.code = 'security' AND p.code IN ('msg.send','msg.read','profile.view','dlp.manage',
                                         'audit.view','incidents.manage','reports.security'))
 OR (r.code = 'employee' AND p.code IN ('msg.send','msg.read','profile.view','complaint.create'))
ON CONFLICT DO NOTHING;

-- Параметры безопасности по умолчанию
INSERT INTO security_settings (key, value, description) VALUES
    ('max_login_attempts',   '5',  'Число неудачных попыток ввода пароля до блокировки'),
    ('lockout_minutes',      '15', 'Длительность блокировки входа, мин'),
    ('session_timeout_min',  '30', 'Таймаут бездействия сессии, мин'),
    ('max_file_mb',          '20', 'Максимальный размер файла, МБ'),
    ('forbidden_ext',        '.exe,.bat,.cmd,.js,.vbs,.ps1,.scr,.msi,.jar', 'Запрещённые расширения файлов'),
    ('notify_security',      '1',  'Уведомлять специалистов по ИБ о нарушениях (1/0)'),
    ('min_password_length',  '8',  'Минимальная длина пароля'),
    ('invite_ttl_hours',     '72', 'Срок действия инвайт-кода, ч')
ON CONFLICT (key) DO NOTHING;

-- Базовый набор DLP-правил
INSERT INTO dlp_rules (name, category, pattern, is_regex, validator, action)
SELECT * FROM (VALUES
    ('Паспорт РФ',            'ПДн',               '\b\d{2}\s?\d{2}\s\d{6}\b|(?i:паспорт)\D{0,20}\d{4}\s?\d{6}', TRUE, NULL,    'block'),
    ('Возможный номер паспорта (10 цифр подряд)', 'ПДн', '(?<![\d+])\d{10}(?!\d)', TRUE, NULL, 'warn'),
    ('СНИЛС',                 'ПДн',               '\b\d{3}-\d{3}-\d{3}[\s-]\d{2}\b',                         TRUE, 'snils', 'block'),
    ('Номер банковской карты','ПДн',               '\b(?:\d[ -]?){15,18}\d\b',                                 TRUE, 'luhn',  'block'),
    ('Номер телефона',        'ПДн',               '(?:\+7|\b8)[\s(-]*\d{3}[\s)-]*\d{3}[\s-]*\d{2}[\s-]*\d{2}\b', TRUE, NULL, 'warn'),
    ('Пароль в открытом виде','Учётные данные',    '(?i)(?:парол[ьяе]|password|pwd)\s*[:=-]\s*\S+',          TRUE, NULL,    'block'),
    ('Токен / API-ключ',      'Учётные данные',    '(?i)(?:api[_-]?key|token|secret)\s*[:=]\s*\S{8,}',       TRUE, NULL,    'block'),
    ('Закрытый ключ',         'Учётные данные',    '-----BEGIN [A-Z ]*PRIVATE KEY-----',                     TRUE, NULL,    'block'),
    ('Гриф «Конфиденциально»','Коммерческая тайна','конфиденциально',                                        FALSE, NULL,   'warn'),
    ('Гриф «Коммерческая тайна»','Коммерческая тайна','коммерческая тайна',                                  FALSE, NULL,   'warn'),
    ('Адрес электронной почты','ПДн',              '[\w.+-]+@[\w-]+\.[\w.]+',                                 TRUE, NULL,    'log')
) AS v(name, category, pattern, is_regex, validator, action)
WHERE NOT EXISTS (SELECT 1 FROM dlp_rules);

-- Обновление правил в уже созданной БД (повторный запуск --init-db безопасен):
-- серия и номер паспорта распознаются и без слова «паспорт» — «4512 345678», «45 12 345678»
UPDATE dlp_rules SET pattern = '\b\d{2}\s?\d{2}\s\d{6}\b|(?i:паспорт)\D{0,20}\d{4}\s?\d{6}'
WHERE name = 'Паспорт РФ' AND pattern <> '\b\d{2}\s?\d{2}\s\d{6}\b|(?i:паспорт)\D{0,20}\d{4}\s?\d{6}';
-- 10 цифр подряд («4512345678») — возможный номер паспорта; это также может быть ИНН организации
-- или номер телефона без кода, поэтому действие «Предупредить», а не «Блокировать»
INSERT INTO dlp_rules (name, category, pattern, is_regex, validator, action)
SELECT 'Возможный номер паспорта (10 цифр подряд)', 'ПДн', '(?<![\d+])\d{10}(?!\d)', TRUE, NULL, 'warn'
WHERE NOT EXISTS (SELECT 1 FROM dlp_rules WHERE name = 'Возможный номер паспорта (10 цифр подряд)');

-- Тестовая группа
INSERT INTO chats (title) VALUES ('Общий') ON CONFLICT (title) DO NOTHING;
