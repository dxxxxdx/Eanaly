#!/usr/bin/env python3
# -*- coding: utf-8 -*-

from __future__ import annotations

import csv
import sys
from collections import defaultdict
from pathlib import Path

try:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection
except ModuleNotFoundError:
    raise SystemExit(
        "Missing dependency: pyelftools\n" "Please run: pip install pyelftools"
    )

MEMORY_REGIONS = {}

# 【优化 1】移除 FOCUS_SECTIONS，不再设限。我们要看所有的段！
TOP_SYMBOLS_PER_SECTION = 20

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4


def hex_addr(value: int | None) -> str:
    if value is None:
        return "-"
    return f"0x{value:08X}"


def region_of(address: int | None) -> str:
    if address is None:
        return "-"
    for name, (origin, length) in MEMORY_REGIONS.items():
        if origin <= address < origin + length:
            return name
    return "?"


def section_flags(flags: int) -> str:
    result = ""
    if flags & SHF_ALLOC:
        result += "A"
    if flags & SHF_WRITE:
        result += "W"
    if flags & SHF_EXECINSTR:
        result += "X"
    return result or "-"


def section_kind(flags: int, file_bytes: int, section_type: str) -> str:
    if flags & SHF_EXECINSTR:
        return "CODE" if file_bytes else "CODE(no image)"
    if flags & SHF_WRITE:
        if section_type == "SHT_NOBITS" or file_bytes == 0:
            return "RAM zero-init"
        return "RAM init"
    return "RODATA"


def segment_flags(flags: int) -> str:
    result = ""
    if flags & 4:
        result += "R"
    if flags & 2:
        result += "W"
    if flags & 1:
        result += "X"
    return result or "-"


def find_load_segment(elf: ELFFile, vma: int):
    for segment in elf.iter_segments():
        if segment["p_type"] != "PT_LOAD":
            continue
        seg_start = int(segment["p_vaddr"])
        seg_end = seg_start + int(segment["p_memsz"])
        if seg_start <= vma < seg_end:
            return segment
    return None


def write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def get_target_elf() -> Path:
    if len(sys.argv) > 1:
        arg_path = Path(sys.argv[1]).resolve()
        if arg_path.is_file():
            return arg_path
        elif arg_path.is_dir():
            elf_files = list(arg_path.glob("*.elf"))
            if len(elf_files) == 1:
                return elf_files[0]

    current_dir = Path.cwd()
    elf_files = list(current_dir.glob("*.elf"))

    if not elf_files and (current_dir / "build").is_dir():
        elf_files = list((current_dir / "build").rglob("*.elf"))

    if not elf_files:
        print(f"Error: No .elf file found in current directory: {current_dir}")
        print("Usage: elf_analyzer [path_to_elf_or_dir]")
        sys.exit(1)

    if len(elf_files) > 1:
        print("Multiple ELF files found. Please specify one:")
        for idx, f in enumerate(elf_files):
            print(f"  [{idx}] {f.relative_to(current_dir)}")
        sys.exit(1)

    return elf_files[0]


def main() -> None:
    try:
        ELF_FILE = get_target_elf()
    except Exception as e:
        print(f"Path error: {e}")
        sys.exit(1)

    output_dir = Path.cwd() / "elf_layout_output"
    output_dir.mkdir(exist_ok=True)

    section_rows: list[dict] = []
    symbol_rows: list[dict] = []

    with ELF_FILE.open("rb") as f:
        elf = ELFFile(f)

        print("=" * 100)
        print(f"Target ELF : {ELF_FILE.resolve()}")
        print(f"Output Dir : {output_dir.resolve()}")
        print("=" * 100)

        section_by_index: dict[int, dict] = {}

        for index in range(elf.num_sections()):
            section = elf.get_section(index)
            name = section.name or f"<section_{index}>"
            flags = int(section["sh_flags"])
            size = int(section["sh_size"])
            vma = int(section["sh_addr"])
            section_type = str(section["sh_type"])

            if not (flags & SHF_ALLOC):
                continue

            segment = find_load_segment(elf, vma)
            lma = None
            image_bytes = 0

            if section_type != "SHT_NOBITS" and segment is not None:
                seg_vma = int(segment["p_vaddr"])
                seg_lma = int(segment["p_paddr"])
                seg_file_end = seg_vma + int(segment["p_filesz"])
                lma = seg_lma + (vma - seg_vma)
                image_bytes = max(0, min(vma + size, seg_file_end) - vma)

            run_region = region_of(vma)
            load_region = region_of(lma) if image_bytes else "-"
            kind = section_kind(flags, image_bytes, section_type)

            row = {
                "section_index": index,
                "section": name,
                "size_bytes": size,
                "vma": hex_addr(vma),
                "runtime_region": run_region,
                "lma": hex_addr(lma) if image_bytes else "-",
                "load_region": load_region,
                "image_bytes": image_bytes,
                "flags": section_flags(flags),
                "type": section_type,
                "kind": kind,
                "_vma_int": vma,
                "_lma_int": lma,
            }
            section_rows.append(row)
            section_by_index[index] = row

        symtab = None
        for section in elf.iter_sections():
            if (
                isinstance(section, SymbolTableSection)
                and section.name == ".symtab"
            ):
                symtab = section
                break
        if symtab is None:
            for section in elf.iter_sections():
                if isinstance(section, SymbolTableSection):
                    symtab = section
                    break

        if symtab is not None:
            for symbol in symtab.iter_symbols():
                symbol_type = symbol["st_info"]["type"]
                symbol_size = int(symbol["st_size"])
                symbol_name = symbol.name

                # 【优化 2】放宽符号命名与大小限制
                # 匿名符号也放行，如果没有名字就用它的类型或地址临时代替
                if not symbol_name:
                    symbol_name = f"<{symbol_type}_{hex_addr(symbol['st_value'])}>"

                section_index = symbol["st_shndx"]
                if not isinstance(section_index, int):
                    continue

                section_row = section_by_index.get(section_index)
                if section_row is None:
                    continue

                section_name = section_row["section"]
                # 【优化 3】去掉了 is_focus_section 的拦截，所有的段全部输出

                symbol_vma = int(symbol["st_value"])
                symbol_lma = None

                if section_row["_lma_int"] is not None:
                    offset_in_section = symbol_vma - section_row["_vma_int"]
                    if offset_in_section >= 0:
                        symbol_lma = (
                            section_row["_lma_int"] + offset_in_section
                        )

                symbol_rows.append(
                    {
                        "section": section_name,
                        "symbol_type": symbol_type,  # 导出真实的符号类型（如 STT_NOTYPE, STT_OBJECT, STT_FUNC）
                        "symbol": symbol_name,
                        "size_bytes": symbol_size,
                        "vma": hex_addr(symbol_vma),
                        "runtime_region": section_row["runtime_region"],
                        "lma": hex_addr(symbol_lma),
                        "load_region": section_row["load_region"],
                    }
                )

    csv_sections = []
    for row in section_rows:
        csv_sections.append(
            {
                key: value
                for key, value in row.items()
                if not key.startswith("_")
            }
        )

    write_csv(output_dir / "sections.csv", csv_sections)
    write_csv(output_dir / "symbols.csv", symbol_rows)
    print(f"Success! Generated CSV files inside: {output_dir}")


if __name__ == "__main__":
    main()