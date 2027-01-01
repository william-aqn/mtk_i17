"""Read-only observation of the original WAP client's certificate handling.

Use a disposable local leaf. No network, flash, trust store changes, authentication
or key exchange. The ARM verifier and the browser policy are left unmodified.
"""

import unittest

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_SP

from check_sms import UI, require
from test_v315_http import END, FD, STACK, V315HTTP
from test_v315_tls import open_tls
from tls_fixture import authority


def handshake(kind, body):
    fragment = bytes([kind]) + len(body).to_bytes(3) + body
    return b"\x16\x03\x01" + len(fragment).to_bytes(2) + fragment


class LocalPeer(V315HTTP):
    """Stop as soon as the client's certificate parser returns."""

    def _send(self):
        fd, ptr, size, flags, endpoint = self._args(5)
        require((fd, flags, endpoint) == (FD, 0, 0) and 0 < size <= 1024, "ClientHello")
        require(not self.tx, "Unexpected client message after ClientHello")
        self.tx.extend(self.cpu.mem_read(ptr, size))
        return size

    def _recv(self):
        fd, ptr, capacity, flags, endpoint = self._args(5)
        require((fd, flags, endpoint) == (FD, 0, 0) and 0 < capacity <= 4096, "Local fixture")
        require(self.rx, "Expected stop before further handshake messages")
        data, self.rx = self.rx[:capacity], self.rx[capacity:]
        self.cpu.mem_write(ptr, data)
        return len(data)


class BrowserTrust(unittest.TestCase):
    def test_factory_wap_certificate_policy(self):
        with authority(rsa=True) as (issue, _, _):
            _, leaf = issue(1)
        vm = LocalPeer()
        open_tls(vm)
        hello = b"\x03\x01" + bytes(range(32)) + b"\x00\x00\x2f\x00"
        chain = len(leaf).to_bytes(3) + leaf
        vm.rx = handshake(2, hello) + handshake(11, len(chain).to_bytes(3) + chain)

        # Observe both configuration and actual use. A parser accepting DER does
        # not tell us whether the client authenticated the peer.
        seen = []
        policy = []

        def observe(cpu, pc, size, data):
            offset = pc - UI
            if offset == 0x1CF674:
                seen.append(("configured", vm._args(2)[1]))
            elif offset == 0x1F6FDC:
                ctx = vm._args(1)[0]
                policy.append((vm._word(ctx + 0x98), vm._word(ctx + 0xA8)))
            elif offset == 0x1F71D0:
                seen.append(("DER", vm._args(1)[0]))
            elif offset == 0x1F7206:
                seen.append("policy")
            elif offset in (0x1F723A, 0x202CA4):
                seen.append("verify")
            elif offset == 0x1EF6FA:
                seen.append(("returned", vm._args(1)[0]))
                cpu.emu_stop()

        for pos in (0x1CF674, 0x1F6FDC, 0x1F71D0, 0x1F7206, 0x1F723A, 0x202CA4, 0x1EF6FA):
            vm.cpu.hook_add(UC_HOOK_CODE, observe, begin=UI + pos, end=UI + pos)
        # Processing the DER record needs a larger budget than the HTTP harness.
        vm.cpu.reg_write(UC_ARM_REG_LR, END | 1)
        vm.cpu.reg_write(UC_ARM_REG_SP, STACK)
        vm.cpu.emu_start(UI + 0x1B4F41, END, count=800_000)
        self.assertEqual(vm.tx[5:11], b"\x01\x00\x00\x29\x03\x01")
        self.assertEqual(vm.rx, b"")
        self.assertEqual(policy, [(0, 0)], "Stock CA pointer and authentication mode")
        self.assertEqual(seen, [("configured", 0), ("DER", 0), "policy", ("returned", 0)])


if __name__ == "__main__":
    unittest.main()
