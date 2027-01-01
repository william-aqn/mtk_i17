"""V315. Профили WAP и соответствие ошибок браузера строкам на экране.

Все ошибки подставляются в память Unicorn. Текущий профиль SIM и последний
код ошибки настоящего телефона не читаются. Трафика и записи на телефон нет.
"""

from check_sms import UI, require, section
from inspect_i17 import BACKUP, BASE, checked_rom
from menu_i17 import label_reader
from telemetry_i17 import profiles
from test_v315_http import V315HTTP


def factory_accounts(vm, rom):
    count = 0
    for pos, network, *_ in profiles(rom, section("ui.raw")):
        require(vm._run(0xEAFDC, 2) == BASE + pos, "V315 factory profile iterator")
        require(not network.startswith("250"), "Unexpected Russian MCC in factory WAP list")
        count += 1
    require(count == 74 and vm._run(0xEAFDC, 2) == 0, "End of factory WAP list")


def browser_errors(vm, label):
    # Активный экран. Перехватывается только показ уже выбранного сообщения.
    vm._put(0xF016EEBC, 0x11400)
    vm.cpu.mem_write(0xF016EED6, b"\x01\x00")
    results = []
    vm.stub[UI + 0x157482] = lambda: results.append(vm._args(2)) or 0
    messages = {}
    for value in range(256):
        results.clear()
        vm._run(0x1B2D08, value)
        if results:
            require(len(results) == 1, "Multiple browser messages")
            messages[value] = results[0][0]
    require(label(0x9566) == "Ошибка связи", "V315 Russian communication message")
    require(label(0x9569) == "Сбой соединения", "V315 Russian connection message")
    require(label(0x956A) == "Сбой защищенного соединения", "V315 Russian TLS message")
    expected = {
        0x9566: [50],
        0x9567: [51],
        0x9568: [52],
        0x9569: [53, 115, 116, 117, 118, 119],
        0x956A: [54],
        0x956B: [110],
        0x956C: [111],
        0x956D: [112],
        0x956E: [113],
        0x956F: [114],
    }
    for key, codes in expected.items():
        require([v for v, k in messages.items() if k == key] == codes, label(key))
    return messages


def translate_errors(vm, messages):
    # Отдельный обработчик перед показом ошибки. Среда профиля и выход
    # моделируются, преобразование кодов выполняет штатный код V315.
    reports = []
    vm.stub[UI + 0x16D298] = lambda: reports.append(vm._args(2)[1]) or 0
    vm.stub[UI + 0x108E24] = lambda: 0

    def translate(profile, code, cause):
        vm.stub[UI + 0x11AD5C] = lambda: profile
        vm._put(0xF0156DA0, cause)
        reports.clear()
        vm._run(0x1BA6E4, 0x11000, code)
        require(len(reports) == 1 and vm._word(0xF0156DA0) == 0, "V315 network cause")
        return reports[0]

    require(translate(11, 27, 0) == 50, "General communication error")
    require(translate(11, 50, 0) == 50, "Unchanged communication error")
    require(translate(11, 51, 0) == 51, "Unchanged host error")
    for profile, cause, result in (
        (11, 1, 53),
        (11, 0xC1B, 110),
        (11, 0xC1D, 111),
        (11, 0xC20, 112),
        (11, 0xC21, 113),
        (10, 2, 114),
        (10, 0xCCD, 115),
        (10, 0xCCE, 116),
        (10, 0xCCF, 117),
        (10, 0xCD0, 118),
        (11, 0xCD3, 119),
    ):
        for code in (51, 53):
            require(translate(profile, code, cause) == result, "V315 error translation")
        require(messages[translate(profile, 54, cause)] == 0x956A, "V315 TLS message")


def selftest():
    rom = checked_rom(BACKUP.read_bytes())
    vm = V315HTTP()
    factory_accounts(vm, rom)
    translate_errors(vm, browser_errors(vm, label_reader(rom)))
    print(
        "V315 offline: 74 factory WAP profiles, no MCC 250. 256 browser codes checked. "
        "50 selects 0x9566, 53 and 115..119 share 0x9569. Actual network cause unknown."
    )


if __name__ == "__main__":
    selftest()
