"""МАКС БОТ для i17. Окно для проверки скомпилированного меню V315 на ПК."""

import argparse
import os
import queue
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from tkinter.scrolledtext import ScrolledText

import maxbot_transport as mx
from build_v315 import assemble, check
from maxbot_handset import (
    EDIT_ADDRESS,
    GUIDE,
    HOME,
    QUICK,
    READ,
    SETTINGS,
    UNLINK,
    VERIFY,
    Handset,
)

sys.dont_write_bytecode = True

WIDTH, HEIGHT, LIMIT = 412, 576, 96
INK, MUTED, PAPER, WHITE = "#132D3F", "#526779", "#EFF4F7", "#FFFFFF"
TEAL, DARK, PALE, RED = "#006C62", "#00564E", "#D1F2EA", "#A12E37"


def font(size, bold=False):
    return ("Segoe UI", -size, "bold" if bold else "normal")


def rounded(canvas, x, y, w, h, color, radius=14):
    r = min(radius, h // 2, w // 2)
    canvas.create_polygon(
        x + r,
        y,
        x + w - r,
        y,
        x + w,
        y,
        x + w,
        y + r,
        x + w,
        y + h - r,
        x + w,
        y + h,
        x + w - r,
        y + h,
        x + r,
        y + h,
        x,
        y + h,
        x,
        y + h - r,
        x,
        y + r,
        x,
        y,
        fill=color,
        smooth=True,
        splinesteps=12,
    )


def icon(c, x, y, name, selected):
    """Monochrome line art, with no external fonts or image dependencies."""
    color = WHITE if selected else TEAL
    c.create_oval(
        x - 22, y - 22, x + 22, y + 22, outline="", fill="#24847A" if selected else "#E1F4F0"
    )

    def line(*points):
        coords = [n + (x if i % 2 == 0 else y) for i, n in enumerate(points)]
        c.create_line(*coords, fill=color, width=2, capstyle="round", joinstyle="round")

    def ring(dx, dy, r):
        c.create_oval(x + dx - r, y + dy - r, x + dx + r, y + dy + r, outline=color, width=2)

    if name == "Центр вызовов":
        line(
            -10,
            -8,
            -5,
            -10,
            -2,
            -4,
            -5,
            -1,
            1,
            5,
            4,
            2,
            10,
            5,
            8,
            10,
            3,
            10,
            -4,
            6,
            -10,
            -3,
            -10,
            -8,
        )
    elif name == "Сообщения":
        line(-11, -7, 11, -7, 11, 8, -11, 8, -11, -7, 0, 1, 11, -7)
    elif name == "Тел. книга":
        line(-8, -10, 9, -10, 9, 10, -8, 10, -8, -10)
        for dy in (-6, 0, 6):
            line(-11, dy, -6, dy)
        ring(1, -3, 3)
        line(-3, 6, -2, 3, 4, 3, 5, 6)
    elif name == "Мультимедиа":
        ring(0, 0, 11)
        line(-3, -5, 5, 0, -3, 5, -3, -5)
    elif name == "Организатор":
        line(-10, -8, 10, -8, 10, 10, -10, 10, -10, -8)
        line(-10, -2, 10, -2)
        for dx in (-5, 5):
            line(dx, -11, dx, -6)
        line(-4, 4, -1, 7, 4, 1)
    elif name == "Установки":
        for dy, dx in ((-7, 4), (0, -4), (7, 3)):
            line(-10, dy, dx - 3, dy)
            line(dx + 3, dy, 10, dy)
            ring(dx, dy, 2.5)
    elif name == "STK":
        line(-8, -11, 3, -11, 9, -5, 9, 11, -8, 11, -8, -11)
        line(-4, -2, 5, -2, 5, 7, -4, 7, -4, -2)
        line(1, -2, 1, 7)
    else:
        ring(0, 0, 11)
        c.create_oval(x - 5, y - 11, x + 5, y + 11, outline=color, width=2)
        line(-10, 0, 10, 0)


class Preview:
    def __init__(self, root, app):
        self.root, self.app = root, app
        self.index = len(app.labels) - 1
        path = Path(__file__).resolve().parent / "maxbot" / "maxbot.gif"
        self.maxbot_icon = tk.PhotoImage(master=root, file=str(path)).subsample(2, 2)
        root.title("МАКС БОТ  ·  i17 Air  ·  Стенд V315")
        root.geometry(f"{WIDTH}x{HEIGHT}")
        root.resizable(False, False)
        root.configure(bg=PAPER)
        self.body = tk.Frame(root, bg=PAPER)
        self.body.place(x=0, y=0, width=WIDTH, height=HEIGHT - 38)
        self.footer = tk.Label(
            root,
            text="Эмулятор ARM на ПК   ·   Телефон не подключён",
            bg=PAPER,
            fg=MUTED,
            font=font(13),
        )
        self.footer.place(x=0, y=538, width=WIDTH, height=32)
        root.bind("<Escape>", self.back)
        root.bind("<Return>", self.enter)
        root.bind("<KP_Enter>", self.enter)
        for key, step in (("Left", -1), ("Right", 1), ("Up", -3), ("Down", 3)):
            root.bind(f"<{key}>", lambda event, n=step: self.move(n))
        self.menu()

    def header(self, title):
        for child in self.body.winfo_children():
            child.destroy()
        top = tk.Canvas(self.body, bg=INK, highlightthickness=0)
        top.place(x=0, y=0, width=WIDTH, height=87)
        top.create_text(
            21, 22, text="i17 Air   /   V315", fill="#B2CCD9", font=font(13, True), anchor="w"
        )
        top.create_text(20, 55, text=title, fill=WHITE, font=font(25, True), anchor="w")
        self.status = tk.Label(self.body, bg=PAPER, fg=MUTED, font=font(13), wraplength=WIDTH - 26)
        self.status.place(x=8, y=452, width=WIDTH - 16, height=37)
        return top

    def button(self, text, action, x, y, width, height, light=False):
        button = tk.Button(
            self.body,
            text=text,
            command=action,
            relief="flat",
            cursor="hand2",
            font=font(15, True),
            bd=0,
            highlightthickness=0,
            bg=PALE if light else TEAL,
            fg=DARK if light else WHITE,
            activebackground="#BCE4DA" if light else DARK,
            activeforeground=DARK if light else WHITE,
        )
        button.place(x=x, y=y, width=width, height=height)
        button.bind("<Return>", lambda event: (button.invoke(), "break")[1])
        return button

    def menu(self):
        top = self.header("Главное меню")
        self.counter = tk.Label(top, bg=INK, fg="#AFF1DE", font=font(15, True))
        self.counter.place(x=322, y=38, width=75, height=34)
        self.grid = tk.Canvas(self.body, bg=PAPER, highlightthickness=0, cursor="hand2")
        self.grid.place(x=10, y=97, width=392, height=354)
        self.grid.bind("<Button-1>", self.click)
        self.grid.focus_set()
        self.action = self.button("Открыть", self.activate, 14, 491, 384, 44)
        self.draw_menu()

    def draw_menu(self):
        self.grid.delete("all")
        self.counter.configure(text=f"{self.index + 1} / {len(self.app.labels)}")
        for i, name in enumerate(self.app.labels):
            x, y = 131 * (i % 3) + 4, 118 * (i // 3) + 4
            selected = i == self.index
            rounded(self.grid, x, y + 2, 122, 108, "#D9E3E9")
            rounded(self.grid, x, y, 122, 108, TEAL if selected else WHITE)
            if i == len(self.app.labels) - 1:
                self.grid.create_image(x + 61, y + 35, image=self.maxbot_icon)
            else:
                icon(self.grid, x + 61, y + 35, name, selected)
            self.grid.create_text(
                x + 61,
                y + 80,
                width=114,
                text=name,
                justify="center",
                fill=WHITE if selected else INK,
                font=font(14, True),
            )
        ready = self.index == len(self.app.labels) - 1
        self.status.configure(
            text="Стрелки для выбора    ·    Enter для открытия"
            if ready
            else "В стенде открывается только «МАКС БОТ».",
            fg=MUTED,
        )
        self.action.configure(
            text="Открыть чат «МАКС БОТ»" if ready else "Выбрать чат «МАКС БОТ»",
            command=self.left_key if ready else self.home,
        )

    def left_key(self):
        self.activate(button=0)

    def home(self):
        self.index = len(self.app.labels) - 1
        self.draw_menu()
        self.grid.focus_set()

    def move(self, step):
        if not self.app.is_open:
            self.index = (self.index + step) % len(self.app.labels)
            self.draw_menu()
            self.grid.focus_set()
            return "break"

    def click(self, event):
        row, dy = divmod(event.y - 4, 118)
        col, dx = divmod(event.x - 4, 131)
        if 0 <= col < 3 and row >= 0 and dx < 122 and dy < 108:
            index = row * 3 + col
            if index < len(self.app.labels):
                self.index = index
                self.grid.focus_set()
                self.draw_menu()
                self.activate()


class Phone(Preview):
    def __init__(self, root, app):
        self.busy = False
        self.connecting = False
        self.testing = False
        self.selection = 0
        super().__init__(root, app)
        self.footer.configure(text="Эмулятор ARM на ПК   ·   Телефон не подключён")
        root.protocol("WM_DELETE_WINDOW", self.exit)

    def exit(self):
        if not self.busy:
            self.app.close()
            self.root.destroy()

    def activate(self, button=2):
        if not self.busy and self.index == len(self.app.labels) - 1:
            self.app.open_maxbot(button=button)
            self.render()

    def move(self, step):
        if self.busy:
            return "break"
        if not self.app.is_open:
            return super().move(step)
        if self.app.editing or self.connecting or self.app.screen == GUIDE:
            return
        if self.app.rows:
            self.selection = (self.selection + (1 if step > 0 else -1)) % len(self.app.rows)
            self.highlight()
        return "break"

    def highlight(self):
        for i, button in enumerate(self.items):
            selected = i == self.selection
            button.configure(bg=TEAL if selected else WHITE, fg=WHITE if selected else INK)
        self.body.focus_set()

    def enter(self, event=None):
        if not self.busy and not self.connecting:
            if not self.app.is_open:
                self.activate()
            elif self.app.editing:
                self.save()
            else:
                self.select(self.selection)
        return "break"

    def back(self, event=None):
        if self.busy:
            return "break"
        if self.connecting:
            self.secret.delete(0, "end")
            self.connecting = False
            # The ARM command consumes its one-time PIN even on cancellation.
            # Empty credentials are rejected locally before the network opens.
            self.app.exchange()
            self.app.notice = "Привязка отменена. Для повтора получите новый код."
        elif not self.app.is_open:
            self.exit()
            return "break"
        else:
            if (
                self.app.screen == HOME
                and self.app.online
                and not self.app.editing
                and not self.testing
                and not messagebox.askyesno(
                    "Завершить сеанс?",
                    "Привязка, переписка и черновик будут удалены из памяти стенда.",
                    parent=self.root,
                )
            ):
                return "break"
            self.app.back()
        self.render()
        return "break"

    def select(self, index):
        if self.busy or self.connecting:
            return
        self.app.choose(index)
        if self.app.command == mx.PAIR:
            self.connect_form()
        elif self.app.command:
            self.advance()
        else:
            self.render()

    def connect_form(self):
        self.connecting = True
        self.header("Привязка")
        self.block("Код уже отправлен в личный чат с ботом?\n" + self.app.address, 98, 63, 15, DARK)
        self.block("Токен отдельного тестового бота", 171, 37, 14)
        self.secret = tk.Entry(
            self.body, font=font(16), show="●", relief="flat", exportselection=False
        )
        self.secret.place(x=14, y=209, width=384, height=38)
        self.ca_path = os.environ.get("I17_MAX_CA_FILE", "")
        self.pick = self.button(
            "Выбрать доверенный корень CA", self.select_anchor, 14, 259, 384, 44, True
        )
        if self.ca_path:
            self.pick.configure(text="Сменить корень CA из настроек")
        self.block(
            "Запросы пойдут с этого ПК на platform-api2.max.ru. "
            "Владелец бота отвечает за токен. Для связи нужен бот без вебхука. "
            "При выходе привязка будет удалена.",
            315,
            120,
            15,
        )
        self.button("Отмена", self.back, 14, 491, 105, 44, True)
        self.button("Проверить в MAX", self.start, 128, 491, 270, 44)
        self.secret.focus_set()

    def select_anchor(self):
        name = filedialog.askopenfilename(
            parent=self.root,
            title="Один проверенный корень CA для MAX",
            filetypes=(("Сертификат", "*.cer *.crt *.der *.pem"), ("Все", "*")),
        )
        if name:
            self.ca_path = name
            self.pick.configure(text="Сменить выбранный корень CA")

    def start(self):
        if not self.connecting or self.busy:
            return
        token = self.secret.get()
        if not (1 <= len(token) <= 4096 and all(33 <= ord(c) <= 126 for c in token)):
            self.status.configure(text="Проверьте токен. Пробелов быть не должно.", fg=RED)
            return
        try:
            root = mx.ca_der(self.ca_path)
        except (OSError, ValueError):
            self.status.configure(text="Выберите проверенный файл корневого сертификата.", fg=RED)
            return
        self.secret.delete(0, "end")
        self.connecting = False
        if not self.testing:
            self.app.worker.connect = mx.live_endpoint
        self.advance(token.encode("ascii"), root)

    def advance(self, token=None, root=None):
        self.busy = True
        self.result = queue.SimpleQueue()
        self.header("МАКС БОТ")
        self.block(
            {
                mx.NEW_PIN: "Готовим одноразовый код…",
                mx.PAIR: "Проверяем бота и личный чат…",
                mx.POST: "Отправляем сообщение…",
                mx.POLL: "Проверяем входящие…",
            }[self.app.command],
            104,
            82,
            17,
            DARK,
        )
        self.block(
            "Дождитесь результата. После потери связи проверьте чат у родителя.", 196, 96, 15, MUTED
        )

        def run():
            try:
                reply = self.app.exchange(token=token, root=root)
                self.result.put(reply.code)
            except Exception:  # noqa: BLE001 -- always release the UI, never display secrets from an error
                self.result.put(-1)

        threading.Thread(target=run, daemon=True).start()
        self.root.after(40, self.wait_result)

    def wait_result(self):
        try:
            code = self.result.get_nowait()
        except queue.Empty:
            self.root.after(40, self.wait_result)
            return
        self.busy = False
        self.render(error=bool(code))
        if code < 0:
            self.status.configure(
                text="Работа стенда прервана. Перед повтором сверьте чат.", fg=RED
            )

    def block(self, text, y, height, size=16, color=INK):
        item = tk.Label(
            self.body,
            text=text,
            wraplength=350,
            justify="left",
            anchor="w",
            font=font(size),
            bg=WHITE,
            fg=color,
            padx=14,
        )
        item.place(x=14, y=y, width=384, height=height)
        return item

    def render(self, error=False):
        a = self.app
        if not a.is_open:
            self.menu()
            return
        self.selection = 0
        if a.editing:
            self.editor()
            return
        title = {
            HOME: "МАКС БОТ",
            SETTINGS: "Настройки",
            QUICK: "Быстрые ответы",
            READ: "Входящее",
            GUIDE: "Инструкция",
            VERIFY: "Отправить?",
            UNLINK: "Отвязать бота?",
        }[a.screen]
        self.header(title)
        self.button("‹  Назад", self.back, 295, 30, 99, 36, True)
        self.items = []
        tip = ""
        if a.screen == GUIDE:
            self.block(a.body, 98, 113)
            self.block(
                "Для проверки укажите токен своего бота и доверенный корневой сертификат. "
                "Получение сообщений через GET /updates доступно для тестов.",
                222,
                126,
                15,
            )
            self.block("Подробности в MAXBOT_SETUP.md в папке проекта.", 357, 78, 15, DARK)
        elif a.rows:
            if a.screen == HOME and not a.online:
                if a.pin:
                    lead = "Отправьте 12 цифр боту в MAX"
                    self.selection = 2
                    tip = "Код действует 5 минут и только для одной проверки."
                else:
                    lead = "Привязка личного чата с родителем"
                    self.selection = 1 if a.address else 0
                    tip = "Сначала введите @имя бота или ссылку https://max.ru/…"
            elif a.screen == HOME:
                lead = a.peer + "   ·   " + a.protocol
                tip = "Новые сообщения появятся после «Обновить»."
            elif a.screen == SETTINGS:
                lead = "Подключение   ·   " + a.protocol
                tip = "При выходе из приложения привязка удаляется."
            elif a.screen == UNLINK:
                lead = "Сообщение и черновик будут удалены"
                tip = "Останутся только данные у самого MAX."
            else:
                lead = "Добавить ответ в черновик"
                tip = "Перед отправкой проверьте текст."
            self.block(lead, 98, 43, 16, DARK)
            for i, label in enumerate(a.rows):
                if len(label) > 35:
                    label = label[:24] + "…" + label[-8:]
                btn = self.row(label, i, 151 + 49 * i, 43)
                if a.screen == HOME and a.pin and i == 1:
                    btn.configure(text="    " + a.pin, font=("Consolas", -23, "bold"))
                self.items.append(btn)
            if a.screen == HOME and not a.online and not a.pin:
                self.block(
                    "Прямое соединение с MAX для тестов. Используйте отдельного бота. "
                    "Сертификат проверяется при каждом подключении.",
                    312,
                    124,
                    15,
                    MUTED,
                )
            self.highlight()
        else:
            self.block(a.peer, 98, 46, 15, DARK)
            text = ScrolledText(
                self.body,
                wrap="word",
                relief="flat",
                bg=WHITE,
                fg=INK,
                font=font(19),
                padx=14,
                pady=14,
            )
            text.place(x=14, y=154, width=384, height=280)
            text.insert("1.0", a.body)
            text.configure(state="disabled")
            tip = "MAX получит текст после подтверждения." if a.screen == VERIFY else "Личный чат"
        self.status.configure(text=a.notice or tip, fg=RED if error else MUTED)
        action = "Отправить в MAX" if a.screen == VERIFY else "Выбрать" if a.rows else "Готово"
        self.button(action, lambda: self.select(self.selection), 14, 491, 384, 44)

    def row(self, text, index, y, height):
        button = self.button(
            f"    {index + 1}     {text}", lambda: self.select(index), 14, y, 384, height, True
        )
        button.configure(anchor="w")
        return button

    def editor(self):
        a = self.app
        addr = a.field == EDIT_ADDRESS
        self.header("Адрес бота" if addr else "Сообщение")
        tip = "Например, @example_bot или https://max.ru/example_bot" if addr else a.peer
        self.block(tip, 98, 68, 16, DARK)
        self.edit = ScrolledText(
            self.body,
            wrap="word",
            relief="flat",
            bg=WHITE,
            fg=INK,
            font=font(17),
            padx=12,
            pady=12,
            undo=False,
        )
        self.edit.place(x=14, y=177, width=384, height=200)
        self.edit.insert("1.0", a.initial)
        self.edit.focus_set()
        self.edit.bind("<Return>", lambda e: (self.save(), "break")[1])
        self.block(
            "До 64 знаков в имени бота. Токен сюда не вводите."
            if addr
            else "До 96 знаков. Сначала сохраните черновик.",
            388,
            58,
            14,
            MUTED,
        )

        def counter(event):
            n = len(self.edit.get("1.0", "end-1c"))
            self.status.configure(text=f"{n} / 96", fg=RED if n > 96 else MUTED)

        self.edit.bind("<KeyRelease>", counter)
        self.button("Отмена", self.back, 14, 491, 123, 44, True)
        self.button("Сохранить", self.save, 147, 491, 251, 44)

    def save(self):
        try:
            self.app.finish(self.edit.get("1.0", "end-1c"))
        except ValueError as exc:
            self.status.configure(text=str(exc), fg=RED)
            return
        self.render()


def check_window(build):
    from maxbot_fixture import NAME, TOKEN, event, mock_max

    root = tk.Tk()
    root.withdraw()
    try:
        with mock_max() as server:
            app = Handset(build, worker=mx.Worker(build=build, connect=server.connect))
            view = Phone(root, app)
            view.testing = True

            def wait():
                limit = time.monotonic() + 35
                while view.busy:
                    check(time.monotonic() < limit, "Window test timeout")
                    root.update()
                    time.sleep(0.01)

            root.update()
            view.activate()
            view.select(0)
            view.edit.insert("1.0", "@" + NAME)
            view.save()
            view.select(1)
            wait()
            check(len(app.pin) == 12, "PIN")
            view.select(2)
            view.back()
            check(not app.pin and not server.sni, "Cancel before network")
            view.select(1)
            wait()
            server.bot.events = [event(app.pin)]
            view.select(2)
            view.secret.insert(0, TOKEN.decode())
            view.ca_path = server.root_path
            view.start()
            wait()
            check(app.online and app.protocol, "Binding")
            view.select(2)
            view.select(1)
            view.select(3)
            check(app.screen == VERIFY and not server.bot.received, "Confirmation")
            view.select(0)
            wait()
            check(server.bot.received == ["Всё хорошо"], "Test reply")
            view.select(5)
            view.select(3)
            view.select(1)
            view.back()
            check(not app.is_open and not app._secret, "Close")
            print("ARM + Tk. Окно и обмен с локальным тестовым ботом проверены.")
    finally:
        root.destroy()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Скрытая проверка с локальным TLS-сервером"
    )
    args = parser.parse_args()
    build = assemble()
    if args.check:
        check_window(build)
    else:
        root = tk.Tk()
        Phone(root, Handset(build))
        root.mainloop()
