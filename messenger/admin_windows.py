"""Панель администратора: пользователи, инвайт-коды, группы, настройки безопасности."""

from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
)
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor

from messenger import theme
from messenger.common import ask_yes, fill_table, guard, make_table, selected_key, smooth_scrolling
from security_module.constants import ROLE_RU, SETTING_LIMITS
from security_module.module import SecurityModule


class AdminPanel(QDialog):
    """Форма 7. Панель администратора — переход ко всем функциям администрирования."""

    def __init__(self, module: SecurityModule, app, parent=None):
        super().__init__(parent)
        self.module, self.app = module, app
        self.setWindowTitle("Панель администратора")
        self.setMinimumWidth(520)
        title = QLabel("Панель администратора")
        title.setProperty("title", True)
        users = module.users()
        stats = QHBoxLayout()
        for caption, value in (
            ("Пользователей", len(users)),
            ("В сети", sum(1 for u in users if u["online"])),
            ("Заблокировано", sum(1 for u in users if u["is_blocked"])),
        ):
            box = QVBoxLayout()
            num = QLabel(str(value))
            num.setProperty("stat", True)
            box.addWidget(num)
            box.addWidget(QLabel(caption))
            stats.addLayout(box)

        grid = QGridLayout()
        actions = [
            ("👥 Пользователи", "Блокировка, роли, завершение сессий", lambda: UsersWindow(module, self).exec()),
            ("🎟 Инвайт-коды", "Регистрация новых сотрудников", lambda: InviteDialog(module, self).exec()),
            ("💬 Группы", "Групповые чаты и участники", lambda: GroupsWindow(module, self).exec()),
            ("⚙ Настройки безопасности", "Пароли, сессии, файлы", lambda: SettingsWindow(module, self).exec()),
            ("📊 Отчёты", "Активность пользователей (.docx / .xlsx)", lambda: app.open_reports(self)),
        ]
        for i, (text, hint, slot) in enumerate(actions):
            btn = QPushButton(text)
            btn.setMinimumHeight(44)
            btn.setToolTip(hint)
            btn.clicked.connect(slot)
            grid.addWidget(btn, i // 2, i % 2)
        layout = QVBoxLayout(self)
        layout.addWidget(title)
        layout.addLayout(stats)
        layout.addLayout(grid)


def user_status(r: dict) -> str:
    """Состояние учётной записи для таблицы пользователей."""
    if r["is_blocked"]:
        return f"Заблокирован администратором: {r['block_reason'] or 'причина не указана'}"
    if r["temp_locked"]:
        until = r["locked_until"].astimezone().strftime("%H:%M")
        return (f"Временно заблокирован до {until}. Причина: неправильно ввёл пароль "
                f"{r['failed_attempts']} раз подряд")
    if r["failed_attempts"]:
        return f"Активен (неудачных попыток входа: {r['failed_attempts']})"
    return "Активен"


class UsersWindow(QDialog):
    """Форма 8. Управление пользователями."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Пользователи")
        self.resize(820, 480)
        self.search = QLineEdit(placeholderText="Поиск по ФИО или логину")
        self.search.textChanged.connect(lambda: self.reload())
        self.table = make_table(["ФИО", "Логин", "Роль", "Статус", "В сети", "Зарегистрирован"])
        buttons = QHBoxLayout()
        for text, slot, prop in (
            ("Заблокировать", self.block, "danger"),
            ("Разблокировать", self.unblock, None),
            ("Сменить роль", self.change_role, None),
            ("Завершить сессию", self.kill, "secondary"),
        ):
            btn = QPushButton(text)
            if prop:
                btn.setProperty(prop, True)
            btn.clicked.connect(lambda _=False, s=slot: s())
            buttons.addWidget(btn)
        layout = QVBoxLayout(self)
        layout.addWidget(self.search)
        layout.addWidget(self.table)
        layout.addLayout(buttons)
        hint = QLabel("Статус обновляется автоматически. «Разблокировать» снимает и блокировку администратора, "
                      "и временную блокировку после неудачных попыток входа.")
        hint.setProperty("muted", True)
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.reload()
        self.timer = QTimer(self)  # статус «временно заблокирован» появляется и снимается сам
        self.timer.timeout.connect(lambda: self.reload(touch=False))
        self.timer.start(5000)

    @guard
    def reload(self, touch: bool = True):
        rows = self.module.users(self.search.text(), touch=touch)
        selected = selected_key(self.table)
        self.rows = {r["id"]: r for r in rows}
        fill_table(
            self.table,
            [
                [
                    r["full_name"],
                    r["login"],
                    r["role_name"],
                    user_status(r),
                    r["online"],
                    r["created_at"],
                ]
                for r in rows
            ],
            [r["id"] for r in rows],
        )
        for i, r in enumerate(rows):  # заблокированные — красным, временно заблокированные — оранжевым
            color = theme.color("error") if r["is_blocked"] else theme.color("warn") if r["temp_locked"] else None
            if color:
                self.table.item(i, 3).setForeground(QColor(color))
            if r["id"] == selected:
                self.table.selectRow(i)

    def _selected(self):
        uid = selected_key(self.table)
        if uid is None:
            QMessageBox.information(self, "Пользователи", "Выберите пользователя в таблице")
        return uid

    @guard
    def block(self):
        uid = self._selected()
        if uid is None:
            return
        reason, ok = QInputDialog.getText(self, "Блокировка", f"Причина блокировки {self.rows[uid]['full_name']}:")
        if ok:
            self.module.block_user(uid, reason)
            self.reload()

    @guard
    def unblock(self):
        uid = self._selected()
        if uid is not None:
            self.module.unblock_user(uid)
            self.reload()

    @guard
    def change_role(self):
        uid = self._selected()
        if uid is None:
            return
        names = list(ROLE_RU.values())
        name, ok = QInputDialog.getItem(
            self, "Смена роли", "Новая роль:", names, names.index(self.rows[uid]["role_name"]), False
        )
        if ok:
            role = next(k for k, v in ROLE_RU.items() if v == name)
            self.module.set_role(uid, role)
            QMessageBox.information(self, "Смена роли", "Роль изменена. Новые права действуют после повторного входа.")
            self.reload()

    @guard
    def kill(self):
        uid = self._selected()
        if uid is not None and ask_yes(self, "Завершение сессии", "Завершить все сессии пользователя?"):
            ended = self.module.kill_session(uid)
            QMessageBox.information(self, "Сессии", "Сессия завершена." if ended else "Активных сессий нет.")
            self.reload()


class InviteDialog(QDialog):
    """Форма 9. Выдача инвайт-кодов и список выданных кодов."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Инвайт-коды")
        self.resize(640, 420)
        self.role = QComboBox()
        for code, name in ROLE_RU.items():
            self.role.addItem(name, code)
        self.role.setCurrentIndex(2)
        create = QPushButton("Создать код")
        create.clicked.connect(lambda: self.create())
        self.code = QLineEdit(readOnly=True, placeholderText="Здесь появится код — передайте его сотруднику")
        top = QHBoxLayout()
        top.addWidget(QLabel("Роль:"))
        top.addWidget(self.role)
        top.addWidget(create)
        self.table = make_table(["Код", "Роль", "Действует до", "Использован", "Кем"])
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.code)
        layout.addWidget(QLabel("Выданные коды (одноразовые, с ограниченным сроком действия):"))
        layout.addWidget(self.table)
        self.reload()

    @guard
    def reload(self):
        fill_table(
            self.table,
            [
                [i["code"], i["role_name"], i["expires_at"], i["used_at"], i["used_by_name"]]
                for i in self.module.invites()
            ],
        )

    @guard
    def create(self):
        code = self.module.create_invite(self.role.currentData())
        self.code.setText(code)
        self.code.selectAll()
        self.code.copy()
        self.reload()
        QMessageBox.information(self, "Инвайт-код", f"Код {code} создан и скопирован в буфер обмена.")


class GroupsWindow(QDialog):
    """Форма 10. Групповые чаты и их участники."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Группы")
        self.resize(640, 420)
        self.groups = QListWidget()
        smooth_scrolling(self.groups)
        self.groups.currentItemChanged.connect(lambda cur, prev: self.show_members())
        self.members = QListWidget()
        smooth_scrolling(self.members)
        new = QPushButton("Создать группу")
        new.clicked.connect(lambda: self.create())
        add = QPushButton("Добавить участника")
        add.clicked.connect(lambda: self.add())
        remove = QPushButton("Исключить")
        remove.setProperty("danger", True)
        remove.clicked.connect(lambda: self.remove())
        left = QVBoxLayout()
        left.addWidget(QLabel("<b>Группы</b>"))
        left.addWidget(self.groups)
        left.addWidget(new)
        right = QVBoxLayout()
        self.members_title = QLabel("<b>Участники</b>")
        right.addWidget(self.members_title)
        right.addWidget(self.members)
        right.addWidget(add)
        right.addWidget(remove)
        layout = QHBoxLayout(self)
        layout.addLayout(left)
        layout.addLayout(right)
        self.reload()

    @guard
    def reload(self, select: int | None = None):
        """Список групп с числом участников; выбранная группа остаётся выбранной после обновления."""
        select = select if select is not None else self._group()
        self.groups.blockSignals(True)  # не перерисовывать участников на каждой строке
        self.groups.clear()
        for g in self.module.groups():
            item = QListWidgetItem(f"#{g['title']} ({g['members']})")
            item.setData(Qt.ItemDataRole.UserRole, g["id"])
            self.groups.addItem(item)
            if g["id"] == select:
                self.groups.setCurrentItem(item)
        self.groups.blockSignals(False)
        self.show_members()

    def _group(self):
        item = self.groups.currentItem()
        return item.data(Qt.ItemDataRole.UserRole) if item else None

    @guard
    def show_members(self):
        self.members.clear()
        gid = self._group()
        if gid is None:
            self.members_title.setText("<b>Участники</b>")
            return
        members = self.module.group_members(gid)
        for m in members:
            item = QListWidgetItem(f"{m['full_name']} ({m['login']})")
            item.setData(Qt.ItemDataRole.UserRole, m["id"])
            self.members.addItem(item)
        self.members_title.setText(f"<b>Участники: {len(members)}</b>")

    @guard
    def create(self):
        title, ok = QInputDialog.getText(self, "Новая группа", "Название группы:")
        if ok:
            gid = self.module.create_group(title)
            self.reload(select=gid)  # новая группа сразу выбрана — можно добавлять участников

    @guard
    def add(self):
        gid = self._group()
        if gid is None:
            return
        in_group = {m["login"] for m in self.module.group_members(gid)}
        logins = [u["login"] for u in self.module.users() if not u["is_blocked"] and u["login"] not in in_group]
        if not logins:
            QMessageBox.information(self, "Группа", "Все активные пользователи уже в этой группе")
            return
        login, ok = QInputDialog.getItem(self, "Добавить участника", "Логин:", logins, 0, False)
        if ok:
            self.module.add_member(gid, login)
            self.reload()  # обновить и состав, и число участников в списке групп

    @guard
    def remove(self):
        gid, item = self._group(), self.members.currentItem()
        if gid is not None and item and ask_yes(self, "Группа", f"Исключить {item.text()}?"):
            self.module.remove_member(gid, item.data(Qt.ItemDataRole.UserRole))
            self.reload()


class SettingsWindow(QDialog):
    """Форма 11. Настройки безопасности (8 параметров)."""

    def __init__(self, module: SecurityModule, parent=None):
        super().__init__(parent)
        self.module = module
        self.setWindowTitle("Настройки безопасности")
        self.setMinimumWidth(560)
        self.fields: dict[str, QLineEdit] = {}
        form = QFormLayout()
        for s in module.settings():
            edit = QLineEdit(s["value"])
            limits = SETTING_LIMITS.get(s["key"])
            edit.setToolTip(f"Допустимо: {limits[0]}–{limits[1]}" if limits else "Расширения через запятую")
            self.fields[s["key"]] = edit
            form.addRow(s["description"] + ":", edit)
        save = QPushButton("Сохранить")
        save.clicked.connect(lambda: self.save())
        layout = QVBoxLayout(self)
        layout.addLayout(form)
        note = QLabel("Изменения применяются сразу, без перезапуска программы. Каждое изменение записывается в журнал.")
        note.setProperty("muted", True)
        note.setWordWrap(True)
        layout.addWidget(note)
        layout.addWidget(save)

    @guard
    def save(self):
        current = {s["key"]: s["value"] for s in self.module.settings()}
        changed = 0
        for key, edit in self.fields.items():
            if edit.text().strip() != current.get(key):
                self.module.set_setting(key, edit.text())  # проверка допустимых значений — в модуле
                changed += 1
        QMessageBox.information(self, "Настройки", f"Сохранено изменений: {changed}")
