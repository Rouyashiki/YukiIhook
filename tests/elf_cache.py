# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

"""Build tiny native ELF files for the file cache without loading them."""

import json
import os
from pathlib import Path
from struct import Struct
import subprocess
import sys
import tempfile
import zipfile


def make_elf(width, machine, *, extra_bytes=None, malformed=False, debugdata=None):
    wide = width == 8
    header = Struct("<16sHHIQQQIHHHHHH" if wide else "<16sHHIIIIIHHHHHH")
    section = Struct("<IIQQQQIIQQ" if wide else "<IIIIIIIIII")
    symbol = Struct("<IBBHQQ" if wide else "<IIIBBH")
    image = bytearray(header.size)
    sections = [bytes(section.size)]
    names = bytearray(b"\0")

    def append(name, kind, data, link=0, entry_size=0, flags=0, info=0):
        image.extend(bytes(-len(image) % width))
        sections.append(section.pack(len(names), kind, flags, 0, len(image), len(data),
                                     link, info, width, entry_size))
        image.extend(data)
        names.extend(name + b"\0")

    if debugdata is None:
        strings = bytearray(b"\0")
        entries = bytearray(symbol.size)

        def add_symbol(offset, i):
            value = 0x100 + i * 32
            # STT_FUNC, section 1 (.text).
            args = (2, 0, 1, value, i + 1) if wide else (value, i + 1, 2, 0, 1)
            entries.extend(symbol.pack(offset, *args))

        if extra_bytes is not None:
            # Each of 512 names uses 65536 bytes including its terminator.
            # Starting the final name one byte earlier exceeds 32 MiB by one.
            strings.extend(b"x" * 65536 + b"\0")
            for i in range(512):
                add_symbol(2 - extra_bytes if i == 511 else 2, i)
        else:
            for i, length in enumerate((1023, 1024, 1300, 4096)):
                add_symbol(len(strings), i)
                start = len(strings)
                strings.extend(bytes([ord("a") + i]) * length + b"\0")
                if i == 1:
                    strings[start + 1] = ord(".")  # Exercise the secondary index.
            if malformed:
                # Zero padding outside the section must not terminate the name.
                add_symbol(len(strings), 4)
                strings.extend(b"bad")
        append(b".text", 1, bytes(0x100 + 33 * (len(entries) // symbol.size)), flags=6)
        append(b".strtab", 3, strings)
        append(b".symtab", 2, entries, link=2, entry_size=symbol.size,
               info=len(entries) // symbol.size)
    else:
        append(b".gnu_debugdata", 1, debugdata)
    append(b".shstrtab", 3, names + b".shstrtab\0")
    image.extend(bytes(-len(image) % width))
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1, 1])
    header.pack_into(image, 0, ident, 1, machine, 1, 0, 0, len(image),
                     0, header.size, 0, 0, section.size, len(sections), len(sections) - 1)
    return image + b"".join(sections)


def main(executable, pointer_bytes, with_xz):
    width = int(pointer_bytes)
    machine = Struct("<H").unpack_from(Path(executable).read_bytes(), 18)[0]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        plain = make_elf(width, machine)
        files = [root / name for name in ("plain.o", "malformed.o", "exact.o", "over.o")]
        files[0].write_bytes(plain)
        files[1].write_bytes(make_elf(width, machine, malformed=True))
        files[2].write_bytes(make_elf(width, machine, extra_bytes=0))
        files[3].write_bytes(make_elf(width, machine, extra_bytes=1))
        archive = root / "sample.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as out:
            out.writestr("fixture.o", plain)
        files.append(root / "sample.zip!" / "fixture.o")
        if with_xz == "1":
            import lzma
            files.append(root / "compressed.o")
            packed = lzma.compress(plain, check=lzma.CHECK_CRC32)
            files[-1].write_bytes(make_elf(width, machine, debugdata=packed))
        prefix_raw = os.environ.get("YUKIIHOOK_ELF_CACHE_EXEC_PREFIX", "")
        prefix = json.loads(prefix_raw) if prefix_raw else []
        subprocess.run([*prefix, executable, *files], check=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
