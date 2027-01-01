"""Check the exact application bytes, menu, settings and a local authenticated dialog."""

import struct

import maxbot_transport as mx
from build_v315 import assemble, policy_table
from inspect_i17 import BACKUP, checked_rom
from maxbot_fixture import NAME, PARENT, TOKEN, encode, event, mock_max
from maxbot_handset import GUIDE, HOME, QUICK, READ, SETTINGS, UNLINK, VERIFY, Handset
from maxbot_resources import BOOK, EMPTY, GOOGLE, SIZE, TITLE, TLS_START, check
from maxbot_resources import FILTER_START as TLS_END
from menu_i17 import label_reader


def content(build):
    original = checked_rom(BACKUP.read_bytes())
    ids = {
        key
        for i in range(207)
        for lo, hi, _ in [struct.unpack_from("<HHH", original, 0x9325E + i * 6)]
        for key in range(lo, hi + 1)
    }
    check(len(ids) == 2502, "Language record count")
    lookup = {}
    for lang in ("ru", "en"):
        read = label_reader(original, lang)
        lookup[lang] = {i: read(i) if i != TITLE else "МАКС БОТ" for i in sorted(ids)}
        lookup[lang][0x912B] = "Белый список" if lang == "ru" else "Whitelist"
        lookup[lang][0x12CF] = "Администраторы" if lang == "ru" else "Administrators"
        lookup[lang][0xBCF8] = "Интернет-радио"
        lookup[lang][0x97DB] = "Тишина в школе" if lang == "ru" else "Quiet hours"
        if lang == "ru":
            lookup[lang][0xBCDE] = lookup[lang][0x3536] = "Фонарик"
    for slot in range(17):
        read = label_reader(build.rom, slot)
        for key, text in lookup["ru" if slot == 11 else "en"].items():
            check(read(key) == text, f"Language slot {slot}, string {key:x}")
    check(
        build.rom[BOOK : BOOK + SIZE * 10] == GOOGLE + EMPTY * 9,
        "Only the requested Google bookmark",
    )
    check(
        build.rom[TLS_START:TLS_END] == mx_worker(build), "Worker installed once at entry address"
    )
    data = build.manifest["maxbot"]
    check(
        data["api"] == "https://" + mx.HOST and build.manifest["application"] == "МАКС БОТ",
        "One direct MAX Bot client",
    )
    worker = build.rom[TLS_START:TLS_END]
    for path in (b"/me\0", b"/subscriptions\0", b"/updates?limit=", b"/messages?user_id="):
        check(path in worker, "Expected Bot API call")
    for link in (b"127.0.0.1", b"localhost", b"http://" + mx.HOST.encode(), b"/i17/"):
        check(link not in worker, "Unexpected secondary connection")
    print("42,534 resource comparisons, 1 bookmark, direct MAX Bot API", flush=True)


def mx_worker(build):
    from maxbot_build import ENTRY, compile_worker

    image = compile_worker()
    data = build.manifest["maxbot"]
    check(
        data["entry"] == ENTRY == build.symbols["max_execute"] and data["bytes"] == len(image),
        "TLS layout",
    )
    return image.ljust(TLS_END - TLS_START, b"\0")


def setup(app, server, enabled):
    check(app.labels[-1] == "МАКС БОТ" and len(app.keys) in (8, 9), "Root tile")
    app.open_maxbot()
    app.choose(2)
    check(app.screen == GUIDE and "5 минут" in app.body, "Onboarding")
    app.back()
    for bad in (
        "http://max.ru/example",
        "https://other.invalid/bot",
        "@a/b",
        "@проверка",
        "a" * 65,
    ):
        app.choose(0)
        app.finish(bad)
        check(not app.address and app.notice, "Invalid public address")
    app.choose(0)
    app.finish("@" + NAME)
    app.choose(1)
    check(app.command == mx.NEW_PIN and app.exchange().code == 0 and app.pin.isdigit(), "Local PIN")
    app.choose(3)
    check(app.exchange().code == 0 and len(app.pin) == 12, "Renew PIN")
    server.bot.events = [event(app.pin)]
    app.choose(2)
    check(app.command == mx.PAIR, "Explicit challenge check")
    r = app.exchange(token=TOKEN, root=server.root)
    check(
        r.code == 0 and app.online and app.peer == "ID " + str(PARENT) and not app.pin,
        "Bound parent",
    )
    check(app.screen == HOME and app.rows[-1] == "Настройки", "Chat opened")
    check(TOKEN not in r.payload and TOKEN not in app.build.rom, "No bot secret in MMI or ROM")
    app.choose(5)
    check(
        app.screen == SETTINGS
        and app.rows
        == [
            "@" + NAME,
            "ID " + str(PARENT),
            "Белый список " + ("вкл." if enabled else "выкл."),
            "Отвязать",
        ],
        "Paired settings",
    )
    app.choose(3)
    check(app.screen == UNLINK, "Unlink confirmation")
    app.choose(0)
    check(app.screen == SETTINGS and app.online, "Cancel unlink")
    app.back()


def dialog(build, enabled):
    with mock_max() as server:
        app = Handset(build, worker=mx.Worker(build=build, connect=server.connect))
        setup(app, server, enabled)
        server.bot.events = [event("Как дела?", mid="mid.in")]
        app.choose(4)
        check(app.exchange().code == 0 and app.unread, "Receive")
        app.choose(4)
        check(not app.command and app.unread, "Do not replace an unread message")
        app.choose(0)
        check(app.screen == READ and app.body == "Как дела?" and not app.unread, "Read")
        app.back()
        app.choose(2)
        check(app.screen == QUICK, "Quick answers")
        app.choose(1)
        check(app.draft == "Всё хорошо", "Draft")
        app.choose(3)
        check(app.screen == VERIFY and app.body == app.draft, "Explicit confirmation")
        app.back()
        check(not app.pending and not app.command and not server.bot.received, "No send on Back")
        app.choose(1)
        app.finish("Ё" * 96)
        app.choose(1)
        app.finish(None)
        check(app.draft == "Ё" * 96, "Cancel keeps full-length edited draft")
        app.choose(3)
        app.choose()
        check(app.command == mx.POST and app.pending and app.screen == HOME, "ARM confirmation")
        server.bot.next_reply = encode({}, status=429)
        check(
            app.exchange().code == mx.API and not app.pending and app.draft == "Ё" * 96,
            "Definite rejection",
        )
        app.choose(1)
        app.finish("Уже дома!")
        app.choose(3)
        app.choose()
        check(
            app.exchange().code == mx.OK
            and not app.pending
            and not app.draft
            and server.bot.received == ["Уже дома!"],
            "Verified send",
        )
        app.choose(2)
        app.choose(2)
        app.choose(3)
        app.choose()
        server.bot.next_reply = b""
        check(app.exchange().code == mx.UNCERTAIN and app.pending, "Lost POST response")
        app.choose(3)
        check(app.notice and not app.command and app.pending, "No duplicate POST")
        app.choose(5)
        app.choose(3)
        app.choose(1)
        check(
            app.screen == HOME
            and not app.online
            and not app.draft
            and not app.pin
            and not app.peer
            and not app.pending
            and not app.address
            and not app._secret
            and not app._root,
            "Remove session, parent ID, token, PIN and chat",
        )
        app.back()
        check(not app.active, "Clean exit")
        print(
            "ARM menu, authenticated pairing, settings, read, reply, rejection, uncertainty, unlink OK"
        )


if __name__ == "__main__":
    build = assemble(policy=policy_table())
    content(build)
    dialog(build, False)
    dialog(assemble(policy=policy_table(["79000000001"], True)), True)
