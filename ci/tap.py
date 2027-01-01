"""Print the centre of the first node whose text or content description contains a label.

    tap.py <dump.xml> <label> [--clickable]

Used by ci/ui-a11y.yml to find a control in a uiautomator dump and tap it with `adb shell input tap`.
"""
import sys
import xml.etree.ElementTree as ET


def main() -> int:
    path, label = sys.argv[1], sys.argv[2]
    only_clickable = "--clickable" in sys.argv[3:]
    root = ET.parse(path).getroot()
    for node in root.iter("node"):
        haystack = f"{node.get('text') or ''}|{node.get('content-desc') or ''}"
        if label not in haystack:
            continue
        if only_clickable and node.get("clickable") != "true":
            continue
        x1, y1, x2, y2 = (int(v) for v in node.get("bounds").replace("][", ",").strip("[]").split(","))
        print((x1 + x2) // 2, (y1 + y2) // 2)
        return 0
    print(f"not found: {label}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
