from __future__ import annotations
import pathlib

def main() -> None:
    bad = []
    src = pathlib.Path("src")
    files = sorted(src.rglob("*.py"))

    if not files:
        print("No .py files found under src/")
        return

    for f in files:
        try:
            f.read_text(encoding="utf-8")
        except Exception as e:
            bad.append((str(f), repr(e)))

    print(f"Checked {len(files)} Python files under src/")

    if not bad:
        print("ALL OK: all files are valid UTF-8 text.")
    else:
        print("BAD FILES (not valid UTF-8 text):")
        for path, err in bad:
            print(f" - {path} | {err}")

if __name__ == "__main__":
    main()
