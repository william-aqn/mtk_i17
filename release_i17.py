"""Reproducible public V315 archive. The private development tree is never zipped."""

from __future__ import annotations

import argparse
import io
import json
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import unquote
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from firmware_i17 import images as i
from firmware_i17 import verify as v
from firmware_i17.phonebook import PhoneVolume, records
from firmware_i17.programmer import agent_image
from firmware_i17.storage import folder, save_new

DIST = i.ROOT / "dist"


def source_file(name):
    """Only flat files from the positive list. No directory traversal or globbing."""
    i.require(
        name in v.FILES and ".." not in name and "\\" not in name, "Unexpected release input."
    )
    path = i.ROOT / name
    folder(path.parent)
    data = i.local_file(path, 20_000_020 if name == v.CATALOG else 1 << 20)
    if path.suffix in (".bat", ".cmd"):
        data, sections = re.subn(
            rb"(?ms)^rem begin development\n.*?^rem end development\n",
            b"",
            data.replace(b"\r\n", b"\n"),
        )
        data = data.replace(b"\n", b"\r\n")
        i.require(
            name == "i17.cmd"
            and sections == 2
            and data.decode("utf-8").startswith("@echo off")
            and b"private" not in data
            and b"recovery_check.py" not in data
            and b"unicorn" not in data,
            "Unexpected wrapper dependency.",
        )
    elif path.suffix in (".md", ".py"):
        data = data.replace(b"\r\n", b"\n")
        # Links to the repository's dist/ and technical notes are outside the ZIP.
        if name == "README.md":
            data = re.sub(rb"(?m)^\[[^\n]+\]\(dist/\) [^\n]+\(TECHNICAL\.md\)\n\n", b"", data)
    return data


def package_files(build, source):
    i.require(
        build.rom[: i.FIRST] == source[: i.FIRST] and len(build.rom) == i.END, "V315 boundaries."
    )
    clean = i.clean_factory(source)
    app = i.release_application(build.rom[i.FIRST :])
    i.require(
        build.manifest["app_sha256"] == app.digest
        and not build.manifest["filter_configured"]
        and build.manifest["maxbot"]["credentials_in_image"] is False,
        "Personal configuration or unknown application.",
    )
    data = {name: source_file(name) for name in v.FILES}
    data[v.ORIGINAL] = clean
    data[v.COMPANION] = f"{i.CLEAN_SHA}  {i.CLEAN_NAME}\n".encode("ascii")
    data[v.APPLICATION] = app.data
    data["manifest.json"] = (json.dumps(v.manifest(), sort_keys=True, indent=2) + "\n").encode(
        "ascii"
    )
    data[v.CHECKS] = v.sums(data)
    return data


def archive(data):
    raw = io.BytesIO()
    with ZipFile(raw, "w", compression=ZIP_DEFLATED, compresslevel=9) as z:
        for name, value in sorted(data.items()):
            info = ZipInfo(name)
            info.create_system = 0
            info.external_attr = 0x20
            z.writestr(info, value, compress_type=ZIP_DEFLATED, compresslevel=9)
    return raw.getvalue()


def scan_private(data, source):
    # No names or numbers are logged, even on failure. All comparisons
    # are in RAM. The original, temporary phone storage and journal stay private.
    people = records(*PhoneVolume(source).book_files())
    words = set()
    for person in people:
        if person.name:
            for enc in ("utf-16le", "utf-8", "cp1251"):
                try:
                    value = person.name.encode(enc)
                except UnicodeEncodeError:
                    continue
                if len(value) >= 5:
                    words.add(value)
        digits = re.sub("[^0-9]", "", person.number)
        if len(digits) >= 8:
            for d in {digits, digits[-10:]}:
                words.update((d.encode("ascii"), d.encode("utf-16le")))
            value = digits + ("f" if len(digits) % 2 else "")
            words.add(
                bytes.fromhex("".join(value[k + 1] + value[k] for k in range(0, len(value), 2)))
            )
    words.update(re.findall(rb"(?<![0-9])[0-9]{12,18}(?![0-9])", source[i.DATA :]))
    words.update(
        (
            i.EXPECTED.encode(),
            i.BACKUP.name.encode(),
            str(i.ROOT).encode(),
        )
    )
    for name, payload in data.items():
        i.require(not any(w in payload for w in words), "Possible personal data in " + name + ".")
        # A terminated "BEGIN/Version/N:" constant belongs to the exporter.
        # Reject any actual vCard, including ones unrelated to this phone.
        i.require(
            not re.search(
                rb"(?i)BEGIN:VCARD\r?\n[^\x00]{0,4096}?(?:\r?\n(?:FN|N|TEL)(?:;[^\x00:\n]{1,128})?:[^\x00\r\n]|END:VCARD)",
                payload,
            ),
            "Contact record in " + name + ".",
        )
    return len(people)


def check_docs(data):
    for name, value in data.items():
        if not name.endswith(".md"):
            continue
        content = value.decode("utf-8")
        for ref in re.findall(r"\]\(([^)]+)\)", content):
            path = unquote(ref.split("#")[0])
            if not path or path.startswith(("https://", "http://")):
                continue
            full = (i.ROOT / name).parent.joinpath(path).resolve()
            i.require(
                full.is_relative_to(i.ROOT) and full.relative_to(i.ROOT).as_posix() in data,
                f"Missing guide or file in {name}: {path}",
            )


def unpack(blob, source):
    with ZipFile(io.BytesIO(blob)) as z:
        i.require(
            z.namelist() == sorted((*v.PAYLOAD, v.CHECKS)) and not z.comment,
            "Only the reviewed file list is permitted.",
        )
        for item in z.infolist():
            i.require(
                0 < item.file_size <= (20_000_020 if item.filename == v.CATALOG else i.SIZE)
                and not item.extra
                and not item.comment
                and not item.is_dir(),
                "Unexpected ZIP metadata.",
            )
        data = {name: z.read(name) for name in z.namelist()}
    checks = data.pop(v.CHECKS)
    v.check_data(data, checks)
    i.require(v.sums(data) == checks, "Checksum file differs.")
    data[v.CHECKS] = checks
    check_docs(data)
    scan_private(data, source)
    return data


def smoke(data):
    """Run the menu's offline checks in a clean Windows directory with spaces."""
    with tempfile.TemporaryDirectory(prefix="i17 V315 ") as tmp:
        base = Path(tmp) / "Чистая сборка"
        for name, value in data.items():
            dest = base / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(value)
        i.require(v.check_folder(base)[0].digest == i.CUSTOM_SHA, "Unpacked application.")
        for name in v.FILES:
            if not name.endswith((".bat", ".cmd")):
                continue
            result = subprocess.run(
                ["cmd.exe", "/d", "/c", "call", str(base / name), "--check"],
                cwd=base,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                timeout=60,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if result.returncode:
                raise i.Stop(
                    name
                    + " --check failed. "
                    + (result.stdout + result.stderr).decode("utf-8", "replace")[-510:]
                )
            print(name, "--check OK", flush=True)
        i.require(not (base / "private").exists(), "Offline verification wrote private files.")
        i.require(
            {p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file()} == set(data),
            "Unexpected files after offline checks.",
        )
        i.require(
            all((base / k).read_bytes() == value for k, value in data.items()),
            "Offline verification changed files.",
        )


def deliver(path, body, check):
    if not check and not path.exists():
        save_new(path, body)
    i.require(i.local_file(path, len(body)) == body, "Existing artifact differs: " + path.name)


def build_release(*, check=False, dry_run=False):
    from build_v315 import assemble, policy_table

    i.require(not i.PREBUILT, "Run this command only in the development workspace.")
    source = i.factory_image()
    agent_image()
    # Do not read the user's seed list. Build the public version explicitly.
    build = assemble(policy=policy_table())
    data = package_files(build, source)
    blob = archive(data)
    i.require(unpack(blob, source) == data, "Archive round trip.")
    print("Release privacy and integrity checks passed.", flush=True)
    smoke(data)
    name = f"i17-Air-V315-{i.CUSTOM_SHA[:12]}-{i.sha(blob)[:8]}.zip"
    sig = f"{i.sha(blob)}  {name}\n".encode("ascii")
    if not dry_run:
        if not check:
            DIST.mkdir(exist_ok=True)
        folder(DIST)
        deliver(DIST / i.CLEAN_NAME, data[v.ORIGINAL], check)
        deliver(DIST / Path(v.COMPANION).name, data[v.COMPANION], check)
        deliver(DIST / name, blob, check)
        deliver(DIST / (name + ".sha256"), sig, check)
    print(name, len(blob), len(data), i.sha(blob))
    i.require(i.factory_image() == source, "The original snapshot changed.")
    return name


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check", action="store_true", help="Rebuild in memory and compare dist files"
    )
    mode.add_argument(
        "--dry-run", action="store_true", help="Check in memory and a temporary directory only"
    )
    build_release(**vars(parser.parse_args()))
