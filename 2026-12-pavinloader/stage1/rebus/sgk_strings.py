"""Decode PavinLoader `_sgK("...", key)` XOR strings from ILSpy C# output. Read-only."""
import argparse
from pathlib import Path
import re

ESC = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "'": "'", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}


def cs_unescape(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c != "\\":
            out.append(c); i += 1; continue
        n = s[i + 1]
        if n == "u":
            out.append(chr(int(s[i + 2:i + 6], 16))); i += 6
        elif n == "x":
            m = re.match(r"[0-9a-fA-F]{1,4}", s[i + 2:])
            out.append(chr(int(m.group(0), 16))); i += 2 + len(m.group(0))
        else:
            out.append(ESC[n]); i += 2
    return "".join(out)


PAT = re.compile(r'_sgK\("((?:[^"\\]|\\.)*)",\s*(\d+)\)')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    args = parser.parse_args()
    src = args.source.read_text(encoding="utf-8")
    for m in PAT.finditer(src):
        line = src.count("\n", 0, m.start()) + 1
        dec = "".join(chr(ord(c) ^ int(m.group(2))) for c in cs_unescape(m.group(1)))
        print(f"{line:5}  {dec!r}")


if __name__ == "__main__":
    main()
