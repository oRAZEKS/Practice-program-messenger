-- =====================================================================
-- Схема базы данных системы обмена сообщениями со встроенным модулем безопасности
-- СУБД: PostgreSQL 16+
-- Автор: Лукашов Владислав Васильевич
-- =====================================================================

-- 1. Роли пользователей (администратор, специалист по ИБ, сотрудник)
CREATE TABLE IF NOT EXISTS roles (
    id          SERIAL PRIMARY KEY,
    code        VARCHAR(32)  NOT NULL UNIQUE,      -- машинное имя роли
    name        VARCHAR(100) NOT NULL              -- название для интерфейса
);

-- 2. Права доступа к функциям системы
CREATE TABLE IF NOT EXISTS permissions (
    id          SERIAL PRIMARY KEY,
    code        VARCHAR(64)  NOT NULL UNIQUE,
    description VARCHAR(255) NOT NULL
);

-- 3. Связь «роль — право» (матрица доступа)
CREATE TABLE IF NOT EXISTS role_permissions (
    role_id       INT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id INT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

-- 4. Пользователи модуля
CREATE TABLE IF NOT EXISTS users (
    id              SERIAL PRIMARY KEY,
    login           VARCHAR(64)  NOT NULL UNIQUE,
    full_name       VARCHAR(200) NOT NULL,
    role_id         INT NOT NULL REFERENCES roles(id),
    password_hash   TEXT NOT NULL,                  -- хеш пароля (Argon2id), открытый пароль не хранится
    is_blocked      BOOLEAN NOT NULL DEFAULT FALSE,
    block_reason    VARCHAR(255),
    failed_attempts INT NOT NULL DEFAULT 0,         -- неудачные попытки ввода пароля подряд
    locked_until    TIMESTAMPTZ,                    -- временная блокировка входа
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 5. Одноразовые инвайт-коды для регистрации
CREATE TABLE IF NOT EXISTS invite_codes (
    id          SERIAL PRIMARY KEY,
    code        VARCHAR(32) NOT NULL UNIQUE,
    role_id     INT NOT NULL REFERENCES roles(id),
    created_by  INT REFERENCES users(id),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_by     INT REFERENCES users(id),
    used_at     TIMESTAMPTZ
);

-- 6. Сессии пользователей
CREATE TABLE IF NOT EXISTS sessions (
    id            SERIAL PRIMARY KEY,
    user_id       INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    workstation   VARCHAR(100),                     -- имя компьютера, с которого выполнен вход
    started_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_activity TIMESTAMPTZ NOT NULL DEFAULT now(),
    ended_at      TIMESTAMPTZ,
    end_reason    VARCHAR(32)                       -- logout / timeout / blocked / admin
);

-- 7. Попытки входа (успешные и неуспешные)
CREATE TABLE IF NOT EXISTS auth_attempts (
    id          SERIAL PRIMARY KEY,
    login       VARCHAR(64),
    workstation VARCHAR(100),                       -- имя компьютера
    success     BOOLEAN NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 8. Групповые чаты
CREATE TABLE IF NOT EXISTS chats (
    id          SERIAL PRIMARY KEY,
    title       VARCHAR(100) NOT NULL UNIQUE,
    created_by  INT REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 9. Участники групповых чатов
CREATE TABLE IF NOT EXISTS chat_members (
    chat_id     INT NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
    user_id     INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    joined_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_read_id INT NOT NULL DEFAULT 0,             -- последнее прочитанное сообщение группы
    PRIMARY KEY (chat_id, user_id)
);

-- 10. Сообщения (текст хранится только в зашифрованном виде)
CREATE TABLE IF NOT EXISTS messages (
    id           SERIAL PRIMARY KEY,
    sender_id    INT NOT NULL REFERENCES users(id),
    recipient_id INT REFERENCES users(id),          -- личное сообщение
    chat_id      INT REFERENCES chats(id),          -- или сообщение в группу
    ciphertext   BYTEA NOT NULL,                    -- AES-256-GCM
    nonce        BYTEA NOT NULL,
    dlp_status   VARCHAR(16) NOT NULL DEFAULT 'clean',  -- clean / warned / blocked
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    read_at      TIMESTAMPTZ,                       -- когда личное сообщение прочитано получателем
    CHECK (recipient_id IS NOT NULL OR chat_id IS NOT NULL)
);

-- 11. Файлы, переданные через модуль (содержимое зашифровано)
CREATE TABLE IF NOT EXISTS files (
    id           SERIAL PRIMARY KEY,
    message_id   INT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    file_name    VARCHAR(255) NOT NULL,
    mime_type    VARCHAR(100),
    size_bytes   INT NOT NULL,
    sha256       CHAR(64) NOT NULL,                 -- контроль целостности
    ciphertext   BYTEA NOT NULL,
    nonce        BYTEA NOT NULL,
    check_status VARCHAR(16) NOT NULL DEFAULT 'checked'  -- checked / unchecked
);

-- 12. Правила контроля содержимого (DLP)
CREATE TABLE IF NOT EXISTS dlp_rules (
    id          SERIAL PRIMARY KEY,
    name        VARCHAR(100) NOT NULL,
    category    VARCHAR(50)  NOT NULL,              -- ПДн / Учётные данные / Коммерческая тайна ...
    pattern     TEXT NOT NULL,                      -- регулярное выражение или ключевое слово
    is_regex    BOOLEAN NOT NULL DEFAULT TRUE,
    validator   VARCHAR(32),                        -- дополнительная проверка (например, luhn)
    action      VARCHAR(16) NOT NULL DEFAULT 'block' CHECK (action IN ('block','warn','log')),
    is_active   BOOLEAN NOT NULL DEFAULT TRUE,
    created_by  INT REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 13. Зафиксированные нарушения
CREATE TABLE IF NOT EXISTS dlp_violations (
    id             SERIAL PRIMARY KEY,
    user_id        INT NOT NULL REFERENCES users(id),
    rule_id        INT REFERENCES dlp_rules(id) ON DELETE SET NULL,
    message_id     INT REFERENCES messages(id) ON DELETE SET NULL,
    source         VARCHAR(16) NOT NULL,            -- text / file / complaint
    fragment_mask  VARCHAR(255),                    -- замаскированный фрагмент (без раскрытия данных)
    action_taken   VARCHAR(16) NOT NULL,
    recipient_id   INT REFERENCES users(id) ON DELETE SET NULL,  -- кому отправлялось (личная переписка)
    chat_id        INT REFERENCES chats(id) ON DELETE SET NULL,  -- в какую группу отправлялось
    reported_by    INT REFERENCES users(id) ON DELETE SET NULL,  -- кто пожаловался (для жалоб)
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 14. Инциденты информационной безопасности
CREATE TABLE IF NOT EXISTS incidents (
    id            SERIAL PRIMARY KEY,
    title         VARCHAR(200) NOT NULL,
    status        VARCHAR(16) NOT NULL DEFAULT 'new' CHECK (status IN ('new','in_work','closed')),
    severity      VARCHAR(16) NOT NULL DEFAULT 'medium' CHECK (severity IN ('low','medium','high')),
    violation_id  INT REFERENCES dlp_violations(id) ON DELETE SET NULL,
    created_by    INT REFERENCES users(id),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at     TIMESTAMPTZ
);

-- 15. Комментарии к инцидентам
CREATE TABLE IF NOT EXISTS incident_comments (
    id           SERIAL PRIMARY KEY,
    incident_id  INT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    author_id    INT NOT NULL REFERENCES users(id),
    text         TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 16. Журнал аудита (события безопасности)
CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGSERIAL PRIMARY KEY,
    user_id     INT REFERENCES users(id),
    event_type  VARCHAR(64) NOT NULL,
    details     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 17. Настройки безопасности (ключ — значение)
CREATE TABLE IF NOT EXISTS security_settings (
    key          VARCHAR(64) PRIMARY KEY,
    value        VARCHAR(255) NOT NULL,
    description  VARCHAR(255) NOT NULL,
    updated_by   INT REFERENCES users(id),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 18. Сформированные отчёты
CREATE TABLE IF NOT EXISTS reports (
    id           SERIAL PRIMARY KEY,
    user_id      INT NOT NULL REFERENCES users(id),
    report_type  VARCHAR(32) NOT NULL,
    file_format  VARCHAR(8)  NOT NULL,
    period_from  DATE NOT NULL,
    period_to    DATE NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Обновление БД, созданной предыдущей версией (повторный запуск --init-db безопасен)
ALTER TABLE messages ADD COLUMN IF NOT EXISTS read_at TIMESTAMPTZ;
ALTER TABLE chat_members ADD COLUMN IF NOT EXISTS last_read_id INT NOT NULL DEFAULT 0;
ALTER TABLE dlp_violations ADD COLUMN IF NOT EXISTS recipient_id INT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE dlp_violations ADD COLUMN IF NOT EXISTS chat_id INT REFERENCES chats(id) ON DELETE SET NULL;
ALTER TABLE dlp_violations ADD COLUMN IF NOT EXISTS reported_by INT REFERENCES users(id) ON DELETE SET NULL;

-- Индексы для частых выборок
CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_unread ON messages(recipient_id, sender_id) WHERE read_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_audit_created      ON audit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_user         ON audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_violations_user ON dlp_violations(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_violations_created ON dlp_violations(created_at DESC);

-- Журнал аудита нельзя изменить или удалить: триггер запрещает UPDATE и DELETE
CREATE OR REPLACE FUNCTION audit_log_readonly() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'Журнал аудита доступен только для добавления записей';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_readonly ON audit_log;
CREATE TRIGGER trg_audit_readonly
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_readonly();
