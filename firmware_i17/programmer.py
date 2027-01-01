############################################################################
#
# Copyright (c) Waybyte Solutions
#
# MT6261/MT2503 Flasher in Python
#
# Based on MT6261 Flash Utility By Georgi Angelov
#
############################################################################
#
# Copyright (C) 2019 Georgi Angelov. All rights reserved.
# Author: Georgi Angelov <the.wizarda@gmail.com> WizIO
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
#
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in
#    the documentation and/or other materials provided with the
#    distribution.
# 3. Neither the name WizIO nor the names of its contributors may be
#    used to endorse or promote products derived from this software
#    without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
# LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
# FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
# COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
# INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
# BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
# OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
# AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
# ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.
#
############################################################################
"""V315-only adapter for Waybyte tool-pymtkflasher 0.2.0.

Keep the vendor's MT6261 agent and ROM/VIVA multi-file protocol. No user
addresses, boot files, formatting options, retry after a failed download, or
fallback transport. DA_MEM can start erasing, so the journal and the final
confirmation must both precede this command.
"""

from __future__ import annotations

import base64
import struct
import time
from dataclasses import dataclass

from .images import (
    AGENT_PATH,
    AGENT_SHA,
    LAYOUT,
    PARTS,
    SIZE,
    Application,
    Stop,
    identify,
    local_file,
    require,
    sha,
)
from .reader import Reader

ACK = 0x5A
ACCEPTED = 0x69
REPEAT = 0xA5
BLOCK = 4096
TABLE = 0x718 + 0x1E5C8
CHUNKS = ((0, 0x718, 0x70007000, 1024, 0xD5AF), (0x718, TABLE, 0x10020000, 2048, 0xE423))


def agent_image():
    try:
        data = base64.b64decode(b"".join(local_file(AGENT_PATH, 210000).split()), validate=True)
    except ValueError as exc:
        raise Stop("Ошибка чтения файла агента Waybyte.") from exc
    check_agent(data)
    return data


def part_number(row):
    x, y, z = struct.unpack_from("<3H", row, 18)
    return (x << 16) | (y << 8) | z


def check_agent(agent):
    require(
        len(agent) == 141816 and sha(agent) == AGENT_SHA,
        "Файл агента MT6261 изменён. Запись запрещена.",
    )
    for i, expected in PARTS.items():
        row = agent[TABLE + i * 36 : TABLE + (i + 1) * 36]
        require(
            part_number(row) == expected and struct.unpack_from("<I", row, 4)[0] == 0x1004520C,
            "Изменилась таблица поддерживаемой памяти.",
        )


@dataclass(frozen=True)
class Plan:
    application: Application
    source_digest: str
    operation: str

    def checked(self):
        target = identify(self.application.data)
        require(
            target == self.application
            and (
                self.operation == "restore" or (self.operation == "install" and not target.factory)
            ),
            "Неверное назначение операции.",
        )
        return target.sections()


class Programmer(Reader):
    def __init__(self, port, agent, log=print):
        super().__init__(port, log)
        check_agent(agent)
        self.agent = agent
        self.part = None
        self.source_digest = None
        self.writing = False
        self.complete = False

    def scan(self):
        before = super().scan()
        self.source_digest = sha(before)
        return before

    def _expect(self, expected, stage):
        require(
            self.receive(len(expected)) == expected, f"Загрузчик отклонил операцию. Этап «{stage}»."
        )

    def _ack(self, stage):
        self._expect(bytes((ACK,)), stage)

    def start_agent(self, plan: Plan):
        """Start the stock third-party download agent in temporary memory.
        The device must accept both transfers and acknowledge the exact
        checksums published with the agent. Stop on any refusal.
        """
        require(
            self.mode == "reader" and self.source_digest == plan.source_digest,
            "Нет проверенного чтения этого сеанса.",
        )
        plan.checked()
        check_agent(self.agent)
        # Reconfirm that the same powered boot port responds before the DA.
        self.command(b"\xa2" + struct.pack(">II", 0x80000008, 1))
        self._expect(b"\x62\x61", "MT6261")
        for register, value in (
            (0xA0700A28, 0x4010),
            (0xA0700A00, 0xF210),
            (0xA0030000, 0x2200),
            (0xA071004C, 0x1A57),
            (0xA071004C, 0x2B68),
            (0xA071004C, 0x042E),
            (0xA0710068, 0x586A),
            (0xA0710074, 1),
            (0xA0710068, 0x9136),
            (0xA0710074, 1),
            (0xA0710000, 0x430E),
            (0xA0710074, 1),
        ):
            self._parameter(register, value)
        self._parameter(0xA0510000, 2, 4)
        self.mode = "loading"
        for start, end, address, chunk, checksum in CHUNKS:
            self.command(b"\xd7" + struct.pack(">III", address, end - start, chunk))
            self._expect(b"\0\0", "приём агента")
            for pos in range(start, end, chunk):
                self.send(self.agent[pos : min(end, pos + chunk)])
            self._expect(struct.pack(">HH", checksum, 0), "сверка агента")
        self.command(b"\xd5" + struct.pack(">I", CHUNKS[0][2]))
        self._expect(b"\0\0", "запуск агента")
        self._expect(b"\xc0\x03\x02\x8e", "версия агента MT6261")
        self.mode = "identifying"
        self.send(bytes.fromhex("a505fe0008007007ffff0200000108"))
        require(
            self.receive(1)[0] in (ACK, ACCEPTED),
            "Неизвестный ответ при настройке агента. Запись запрещена.",
        )
        # There are no supported entries beyond the last reviewed row.
        for i in range(max(PARTS) + 1):
            row = self.agent[TABLE + i * 36 : TABLE + (i + 1) * 36]
            self.send(row)
            result = self.receive(1)[0]
            if result == ACK:
                self._expect(b"\xa5\x69", "тип памяти")
                require(
                    i in PARTS and PARTS[i] == part_number(row),
                    "Память вне списка проверяемых конфигураций 4 МиБ. Запись запрещена.",
                )
                self.part = PARTS[i]
                break
            require(result == ACCEPTED, "Агент не смог определить микросхему памяти.")
        require(self.part is not None, "Не распознана память телефона.")
        self.send(b"\0" * 4)
        # Upstream allows a short diagnostics frame. A separate complete
        # speed/sync exchange below must succeed before any erase action.
        self.port.timeout = 1
        self.port.read(256)
        self._sync()
        self.mode = "identified"
        self.log(f"Ответ агента соответствует памяти {self.part:06X} из таблицы V315.")
        return self.part

    def _sync(self):
        self.send(b"\xd2\x02\x01")
        self._ack("выбор скорости")
        self.send(b"\x5a")
        self.port.baudrate = 460800
        time.sleep(0.2)
        for _ in range(10):
            self.send(b"\xc0")
            if self.port.read(1) == b"\xc0":
                break
            time.sleep(0.02)
        else:
            raise Stop("Синхронизация USB не удалась.")
        self.send(b"\x5a")
        self._ack("синхронизация")
        for n in range(256):
            self.command(bytes((n,)))
        self.port.timeout = 20

    def _prepare_sections(self):
        # The only two allowed file ranges come from the factory headers.
        # This is the first operation that can change nonvolatile storage.
        self.send(b"\xd3\xa5\x02")
        for start, end, kind in LAYOUT:
            self.send(struct.pack(">III", start, end - 1, kind))
            self._ack("границы раздела")
        self._expect(bytes((len(LAYOUT), ACK)), "подтверждение списка разделов")
        for _section in LAYOUT:
            n = int.from_bytes(self.receive(4), "big")
            require(n <= SIZE // 1024, "Недопустимый размер ответа агента.")
            for _ in range(n):
                self._ack("подготовка сектора")
        self._ack("подготовка разделов")

    def _send_section(self, data):
        total = 0
        for pos in range(0, len(data), BLOCK):
            packet = data[pos : pos + BLOCK]
            checksum = sum(packet) & 0xFFFF
            for _ in range(3):
                self.send(b"\x5a")
                self.send(packet)
                self.send(struct.pack(">H", checksum))
                reply = self.receive(1)[0]
                if reply == ACCEPTED:
                    total += checksum
                    break
                require(reply == REPEAT, "Отклонён блок прошивки.")
                # The agent can request a retransmission of this packet
                # only. There is never a retry after an ambiguous timeout.
                self._ack("готовность повторить блок")
                self.send(b"\x69")
            else:
                raise Stop("Лимит повторной передачи блока исчерпан.")
            if pos % (256 * 1024) == 0 or pos + len(packet) == len(data):
                self.log(f"  {pos + len(packet)} / {len(data)} байт")
        return total & 0xFFFF

    def program(self, plan, receipt):
        """Require a one-use receipt for this read, this target and this chip."""
        sections = plan.checked()
        require(
            self.mode == "identified"
            and self.part in PARTS.values()
            and not self.writing
            and self.source_digest == plan.source_digest,
            "Запись не подготовлена.",
        )
        receipt.consume(plan, self.part)
        self.writing = True
        self.mode = "writing"
        self._prepare_sections()
        self.send(b"\xd5")
        self._ack("начало передачи")
        self.send(struct.pack(">BI", 0, BLOCK))
        self._expect(b"\x5a\x5a", "размер пакета")
        checks = []
        for name, section in zip(("ROM", "VIVA"), sections, strict=True):
            self.log(f"Передача {name}")
            checks.append(self._send_section(section))
        self._expect(b"\x5a" * 3, "завершение передачи")
        for checksum in checks:
            self.send(struct.pack(">H", checksum))
            self._ack("контрольная сумма раздела")
        self.complete = True
        self.mode = "sent"

    def reset(self):
        if self.mode == "reader":
            super().reset()
        elif self.mode in ("identified", "sent"):
            self.mode = "reset"
            self.port.timeout = 3
            # Waybyte's normal restart sequence. Never request FAT formatting.
            for request in (b"\xb9", b"\xc9\x00", b"\xdb\x01\x40\0\0\0\0"):
                self.send(request)
                self._ack("перезапуск")
        # No additional commands during an incomplete erase or failed load.
