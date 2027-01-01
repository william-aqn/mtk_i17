"""Exercise the application after compression, unpacking and linking, with no phone."""

from functools import partial
from itertools import product

from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

from access_fixture import MemoryFiles
from build_v315 import (
    APP,
    BASE,
    END,
    FIRST,
    LIMIT,
    PAGE,
    POLICY_BYTES,
    UI_BASE,
    assemble,
    check,
    policy_table,
)
from check_sms import emulate
from input_i17 import MODES, Editor
from maxbot_handset import GUIDE, HOME, Handset
from test_delivery import continuation
from test_origin import CALLS, at_check, origin_cpu
from test_routes import TRUSTED
from test_stock import CTX


def voice(build, enabled, *, setup=None):
    cpu = origin_cpu()
    if setup is None:
        MemoryFiles().bind(cpu)
    else:
        setup(cpu)
    cpu.mem_write(BASE, build.rom[:0x12C44C])
    cpu.mem_write(UI_BASE, build.ui)
    count = 0
    for (event, site), sim in product(CALLS.items(), (0, 1)):
        # TOA, digits, presentation flags, original blacklist, policy match.
        cases = [
            (0x91, TRUSTED, 0, 0, True),
            (0x91, b"79000000002", 0, 0, False),
            (0x91, b"79990000001", 0, 0, False),
            (0x91, b"442079460000", 0, 0, True),
            (0x91, b"123456789012345", 0, 0, True),
            (0x91, b"1234567890123456", 0, 0, False),
            (0x91, b"", 0, 0, False),
            (0x91, b"900", 0, 0, False),
            (0x91, b"89000000001", 0, 0, False),
            (0x91, b"*31#" + TRUSTED, 0, 0, False),
            (0x91, TRUSTED, 0x20, 0, False),
            (0x91, TRUSTED, 0x40, 0, False),
            (0x91, TRUSTED, 0x60, 0, False),
            (0x81, TRUSTED, 0, 0, False),
            (0xD0, TRUSTED, 0, 0, False),
            (0xA1, b"89000000001", 0, 0, True),
            (0x91, TRUSTED, 0, 1, True),
            (0x91, TRUSTED, 0, 4, True),
        ]
        for toa, digits, flags, mask, match in cases:
            at_check(cpu, event, sim, toa, digits, flags=flags, stop_pc=site)
            cpu.mem_write(CTX + 0x21, bytes([mask]))
            # Start at the call instruction in the rebuilt UI. Do not write
            # the result register or choose a replacement continuation.
            sp = cpu.reg_read(UC_ARM_REG_SP)
            cpu.ctl_flush_tb()
            cpu.emu_start(site | 1, site + 4, count=200000)
            passed = not mask and (not enabled or match)
            check(
                cpu.reg_read(UC_ARM_REG_PC) == site + 4
                and cpu.reg_read(UC_ARM_REG_R0) == int(not passed)
                and cpu.reg_read(UC_ARM_REG_SP) == sp,
                f"Native predicate {event:#x}, case {count}",
            )
            if event == 0x39C8:
                cpu.emu_start((site + 4) | 1, UI_BASE + 0x2519DA, count=8)
                check(
                    cpu.reg_read(UC_ARM_REG_PC) == UI_BASE + 0x2519DA
                    and cpu.reg_read(UC_ARM_REG_R0) == int(passed),
                    "Initial disposition",
                )
            else:
                cpu.emu_start((site + 4) | 1, UI_BASE + 0x25215A, count=2)
                expected = UI_BASE + (0x25215A if passed else 0x25210C)
                check(cpu.reg_read(UC_ARM_REG_PC) == expected, "Updated disposition")
            count += 1
    return count


def messages(build, enabled, *, setup=None):
    counts = [0, 0, 0]
    samples = (
        (TRUSTED, 0x91, True),
        (b"79000000002", 0x91, False),
        (b"79990000001", 0x91, False),
        (b"900", 0x81, False),
        (b"BANK", 0xD0, False),
        (TRUSTED, 0xD0, False),
        (TRUSTED, 0x81, False),
        (b"89000000001", 0xA1, True),
    )
    for (sender, toa, match), sim, dcs, pid in product(
        samples, (0x101, 0x102), (0, 0x10), (0, 0x40)
    ):
        allowed = not enabled or match
        resume = partial(
            continuation,
            sim,
            pid,
            dcs,
            None,
            allowed,
            counts,
            native=build.symbols["sms_delivery"],
            setup=setup,
        )
        emulate(
            build.rom[:0x12C44C],
            build.ui,
            build.main,
            sim,
            sender,
            toa,
            dcs,
            pid=pid,
            after_decode=resume,
        )
    check(counts == ([32, 8, 24] if enabled else [32, 32, 0]), "Unexpected SMS counts")
    segments = [0, 0, 0]
    for (sender, toa, match), sim, dcs, part in product(
        samples[:2], (0x101, 0x102), (0, 0x10, 0x11, 0x12, 0x13), (None, 1, 2)
    ):
        allowed = not enabled or match or dcs in (0x12, 0x13)
        resume = partial(
            continuation,
            sim,
            0,
            dcs,
            None,
            allowed,
            segments,
            native=build.symbols["sms_delivery"],
            setup=setup,
        )
        emulate(
            build.rom[:0x12C44C],
            build.ui,
            build.main,
            sim,
            sender,
            toa,
            dcs,
            part=part,
            after_decode=resume,
        )
    check(segments == ([0, 42, 18] if enabled else [0, 60, 0]), "Unexpected class/segment path")
    return sum(counts) + sum(segments)


def screens(build, enabled):
    check(enabled == build.manifest["filter_configured"], "Whitelist status")
    for key, hide in product((0, 2), (False, True)):
        app = Handset(build, hide_stk=hide)
        app.open_maxbot(key)
        check(
            app.title == "МАКС БОТ" and app.rows == ["Адрес бота", "Получить код", "Инструкция"],
            "Only direct MAX",
        )
        app.choose(2)
        check(app.screen == GUIDE and "@имя" in app.body, "MAX guide")
        app.back()
        app.choose(0)
        check(app.editing and app.limit == 96, "Bot address editor")
        app.finish("https://max.ru/Example_Bot/")
        check(app.address == "@example_bot", "Normalized MAX address")
        app.choose(1)
        check(
            app.exchange().code == 0 and app.pin.isdigit() and len(app.pin) == 12,
            "ARM challenge without network",
        )
        app.choose(0)
        app.finish(None)
        check(app.screen == HOME and app.address == "@example_bot", "Cancel keeps public name")
        app.back()
        check(not app.active and not app.pin, "Closed and cleared MAX Bot group")
    Editor(build.rom[:0x12C44C], build.ui).cycle(tuple(MODES), check_symbols=True)


def main():
    for bad in (
        [""],
        ["900"],
        ["+79000000001"],
        ["00123456789"],
        ["A" * 11],
        ["12345678"] * 2,
        ["1234567890123456"],
        list(range(21)),
    ):
        try:
            policy_table(bad)
        except ValueError:
            continue
        raise AssertionError("Invalid policy accepted")
    numbers = [TRUSTED.decode(), "442079460000", "123456789012345"]
    off = assemble(policy=policy_table())
    on = assemble(policy=policy_table(numbers, True))
    address = on.symbols["v315_permissions"] - BASE
    check(FIRST < PAGE < APP <= address < address + POLICY_BYTES <= LIMIT < END, "List bounds")
    check(
        on.rom[:address] == off.rom[:address]
        and on.rom[address + POLICY_BYTES :] == off.rom[address + POLICY_BYTES :],
        "Configuration must affect only the list",
    )
    for build, enabled in ((off, False), (on, True)):
        screens(build, enabled)
        calls = voice(build, enabled)
        sms = messages(build, enabled)
        print(
            f"Policy {'on' if enabled else 'off'}: {calls} calls, {sms} SMS, "
            "4 menu-to-MMI paths, input cycle OK"
        )
    print("Both synthetic builds tested in memory. Device and network not used.")


if __name__ == "__main__":
    main()
