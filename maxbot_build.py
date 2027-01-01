"""Reproducible, source-only cross build of the i17 MAX Bot TLS worker."""

import hashlib
import subprocess
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path

from inspect_i17 import BASE
from maxbot_resources import FILTER_START as TLS_END
from maxbot_resources import TLS_START, check
from test_arm import DEFAULT_LLVM

HERE = Path(__file__).resolve().parent
VERSION = "mbedtls-4.1.2"
SOURCE = HERE / "deps" / (VERSION + ".tar.bz2")
SOURCE_SHA256 = "392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126"
OWN = HERE / "maxbot/tls"
MAX_CA = HERE / "deps" / "I17MAX.CER"
MAX_CA_SHA = "d26d2d0231b7c39f92cc738512ba54103519e4405d68b5bd703e9788ca8ecf31"
RADIO_CA = {
    "ISRGRootX1": "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6",
    "ISRGRootX2": "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470",
    "GTSRootR1": "d947432abde7b7fa90fc2e6b59101b1280e0e1c7e4e40fa3c6887fff57a7f4cf",
    "GTSRootR4": "349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d",
}
ENTRY = BASE + TLS_START + 1
RADIO_EXECUTE = ENTRY + 0x60
RADIO_OPEN = ENTRY + 0xE0
MOBILE_ENTRY = ENTRY + 0xE8
MOBILE_SMS = ENTRY + 0xF0
LCD_ENTRY = ENTRY + 0xF8
MODULES = (
    "http.c",
    "https.c",
    "json.c",
    "logic.c",
    "runtime.c",
    "soc.c",
    "entry.S",
    "abi.S",
    "radio_stream.c",
    "radio_ui.c",
    "radio_list.c",
    "radio_player.c",
    "radio_trust.c",
    "bot_ui.c",
    "bot_vault.c",
    "shot.c",
    "cooperate.S",
)


def extract(work):
    check(
        hashlib.sha256(SOURCE.read_bytes()).hexdigest() == SOURCE_SHA256,
        "Mbed TLS 4.1.2 archive does not match the pinned release",
    )
    # Start with an empty build folder. No host configuration, generated probe
    # or object left from earlier experiments is ever linked.
    with tarfile.open(SOURCE) as tar:
        inputs = [
            x
            for x in tar
            if x.isfile()
            and x.name.startswith(VERSION + "/")
            and not any(
                part in x.name
                for part in (
                    "/tests/",
                    "/framework/",
                    "/programs/",
                    "/.github/",
                    "/scripts/",
                    "/docs/",
                )
            )
        ]
        tar.extractall(work, members=inputs, filter="data")
    return work / VERSION


def support_ru_numeric_names(module: Path):
    """Support the two numeric registration attributes in MAX's X.509 subject.

    The DER supplied for certificate/chain/signature validation is untouched.
    NumericString is allowed only for a 10-digit INN or 13-digit OGRN. No
    changes to CN, SAN, issuer comparison, dates, TLS or PSA cryptography.
    """
    src = module / "library/x509.c"
    raw = src.read_bytes()
    check(
        hashlib.sha256(raw).hexdigest()
        == "7755ce29dcc61c98440170798cab729742a078cd3aaad6fc658a1f85e123f6bb",
        "Unexpected Mbed TLS name parser",
    )
    old = "**p != MBEDTLS_ASN1_BIT_STRING) {"
    anchor = "    val->p = *p;"
    code = raw.decode("utf8")
    check(code.count(old) == code.count(anchor) == 1, "X.509 NumericString hooks")
    rule = r"""    /* i17 addition. DER NumericString for the subject's Russian
     * corporate INN (1.2.643.100.4) and OGRN (1.2.643.100.1). */
    if (val->tag == 0x12) {
        if (oid->len != 5 || memcmp(oid->p, "\x2a\x85\x03\x64", 4) != 0 ||
            !((oid->p[4] == 4 && val->len == 10) ||
              (oid->p[4] == 1 && val->len == 13))) {
            return MBEDTLS_ERR_X509_INVALID_NAME;
        }
        for (size_t j = 0; j < val->len; ++j) {
            if ((*p)[j] < '0' || (*p)[j] > '9') {
                return MBEDTLS_ERR_X509_INVALID_NAME;
            }
        }
    }
"""
    code = code.replace(old, "**p != MBEDTLS_ASN1_BIT_STRING && **p != 0x12) {")
    src.write_bytes(code.replace(anchor, rule + anchor).encode("utf8"))


def radio_roots():
    roots = []
    for name, digest in RADIO_CA.items():
        cert = (HERE / "deps" / (name + ".CER")).read_bytes()
        check(hashlib.sha256(cert).hexdigest() == digest, "Radio root DER " + name)
        roots.append(cert)
    check(sum(map(len, roots)) <= 4096, "Radio root limit")
    return roots


@lru_cache(maxsize=1)
def compile_worker(llvm=DEFAULT_LLVM):
    return link_worker(llvm)


def link_worker(llvm=DEFAULT_LLVM, *, link_report=None):
    with tempfile.TemporaryDirectory(prefix="i17-max-") as directory:
        work = Path(directory)
        ca = MAX_CA.read_bytes()
        check(len(ca) == 1478 and hashlib.sha256(ca).hexdigest() == MAX_CA_SHA, "MAX root DER")
        (work / "max_ca.h").write_text(
            "static const unsigned char max_ca[] = {" + ",".join(map(str, ca)) + "};\n",
            encoding="ascii",
        )
        certs = radio_roots()
        (work / "radio_ca.h").write_text(
            "static const unsigned char radio_ca[] = {"
            + ",".join(map(str, b"".join(certs)))
            + "};\nstatic const unsigned short radio_sizes[] = {"
            + ",".join(str(len(c)) for c in certs)
            + "};\n",
            encoding="ascii",
        )
        m = extract(work)
        support_ru_numeric_names(m)
        psa = m / "tf-psa-crypto"
        includes = [OWN, OWN / "freestanding", m / "include", m / "library"] + [
            psa / part
            for part in (
                "include",
                "core",
                "dispatch",
                "drivers/builtin/include",
                "drivers/builtin/src",
                "utilities",
                "extras",
                "platform",
            )
        ]
        vendor = sorted({f for folder in includes[3:] for f in folder.glob("*.c")})
        sources = vendor + [OWN / f for f in MODULES]
        check(len(vendor) == 110 and len({f.stem for f in sources}) == len(sources), "TLS inputs")

        def run(tool, *args):
            result = subprocess.run(
                [llvm / tool, *args],
                cwd=work,
                text=True,
                capture_output=True,
                check=False,
                timeout=90,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if result.returncode:
                raise RuntimeError(f"{tool} failed ({result.returncode})\n{result.stderr[-2400:]}")
            return result.stdout

        flags = [
            "--target=armv5te-none-eabi",
            "-mthumb",
            "-frwpi",
            "-flto",
            "-Oz",
            "-std=c11",
            "-ffunction-sections",
            "-fdata-sections",
            "-ffreestanding",
            "-fno-unwind-tables",
            "-fno-asynchronous-unwind-tables",
            "-fno-ident",
            "-DNDEBUG",
            '-DMBEDTLS_CONFIG_FILE="i17_ssl.h"',
            '-DTF_PSA_CRYPTO_CONFIG_FILE="i17_psa.h"',
            f"-I{work}",
            *[f"-I{folder}" for folder in includes],
        ]

        def compile_one(source):
            obj = source.stem + ".o"
            warn = ["-Wall", "-Wextra", "-Werror"] if source.parent == OWN else []
            # Keep the byte primitives within the short Thumb B range of abi.S.
            mode = ["-fno-lto"] if source.name == "runtime.c" else []
            run("clang.exe", *flags, *warn, *mode, "-c", source, "-o", obj)
            return obj

        with ThreadPoolExecutor(max_workers=5) as pool:
            objects = list(pool.map(compile_one, sources))
        roots = {
            "radio_run",
            "bot_dispatch",
            "vault_run",
            "radio_enter",
            "radio_start",
            "radio_stop",
            "mx_tls_host",
            "mx_run",
            "mx_https",
            "mbedtls_ssl_handshake",
            "mbedtls_ssl_set_hostname",
            "mbedtls_ssl_get_verify_result",
            "mbedtls_x509_crt_parse_der_nocopy",
        }
        exports = [f"--undefined={name}" for name in sorted(roots)]
        # Re-run the ARM compiler for the optimized bitcode. lld's final LTO
        # code generator loses -frwpi and addresses bss through absolute zero.
        native = [obj for obj in objects if (work / obj).read_bytes()[:2] != b"BC"]
        run(
            "ld.lld.exe",
            "--save-temps",
            "--lto-O2",
            "--gc-sections",
            *exports,
            "-T",
            OWN / "layout.ld",
            *objects,
            "-o",
            "merged",
        )
        (merged,) = work.glob("merged.*.opt.bc")
        run("clang.exe", *flags, "-fno-lto", "-c", merged, "-o", "merged.o")
        map_flags = ["-Map=worker.map"] if link_report is not None else []
        run(
            "ld.lld.exe",
            "--gc-sections",
            *exports,
            *map_flags,
            "-T",
            OWN / "layout.ld",
            *native,
            "merged.o",
            "-o",
            "worker.elf",
        )
        if link_report is not None:
            before_lto = run("llvm-nm.exe", "-A", "-P", "--defined-only", *objects)
            link_report((work / "worker.map").read_text(encoding="utf-8"), before_lto)
        check(
            not run("llvm-nm.exe", "--undefined-only", "worker.elf").strip(),
            "Unresolved TLS symbol",
        )
        symbols = {
            parts[2]: int(parts[0], 16)
            for row in run("llvm-nm.exe", "--defined-only", "worker.elf").splitlines()
            if len(parts := row.split()) == 3 and parts[1].lower() == "t"
        }
        check(
            symbols.get("max_execute") == ENTRY - 1
            and symbols.get("radio_execute") == RADIO_EXECUTE - 1
            and symbols.get("radio_open") == RADIO_OPEN - 1
            and symbols.get("mobile_entry") == MOBILE_ENTRY - 1
            and symbols.get("mobile_sms") == MOBILE_SMS - 1
            and symbols.get("lcd_entry") == LCD_ENTRY - 1
            and symbols.get("vault_execute") == ENTRY + 0x100 - 1
            and roots <= symbols.keys(),
            "MAX worker and certificate validation must be present at link time",
        )
        run("llvm-objcopy.exe", "-O", "binary", "--only-section=.text", "worker.elf", "worker.bin")
        result = (work / "worker.bin").read_bytes()
        check(
            0 < len(result) <= TLS_END - TLS_START
            and b"platform-api2.max.ru\0" in result
            and result.count(ca) == 1
            and result.count(b"".join(certs)) == 1
            and "I17TLS.DAT".encode("utf-16le") not in result,
            "ARM module size or MAX origin",
        )
        return result


def install_worker(image, llvm):
    worker = compile_worker(llvm)
    image[TLS_START:TLS_END] = worker.ljust(TLS_END - TLS_START, b"\0")
    return {
        "entry": ENTRY,
        "offset": TLS_START,
        "bytes": len(worker),
        "free_bytes": TLS_END - TLS_START - len(worker),
        "sha256": hashlib.sha256(worker).hexdigest(),
        "library": VERSION,
        "source_sha256": SOURCE_SHA256,
        "protocols": ["TLS 1.2", "TLS 1.3"],
        "trust": "MAX-only Russian Trusted Root CA or locally confirmed SHA-256 from microSD, chain, time, DNS",
        "max_ca_sha256": MAX_CA_SHA,
        "api": "https://platform-api2.max.ru",
        "mode": "GET /updates (development)",
        "socket": "V315 SOC with MMI notifications or lab socket callbacks",
        "os_adapter": "V315 MMI timer, application heap, clock, account and SOC events",
        "setup": "manual or foreground administrator SMS, private chat confirmed on device",
        "storage": "AES-256-GCM on microSD, authenticated state on internal volume",
        "credentials_in_image": False,
    }


if __name__ == "__main__":
    data = compile_worker()
    print(len(data), hashlib.sha256(data).hexdigest())
