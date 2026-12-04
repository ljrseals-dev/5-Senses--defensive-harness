"""Prints the family / evidence / rule-status table to the screen. Writes nothing."""
from .families import FAMILIES


def render() -> str:
    lines = ["DEFENSIVE HARNESS v2: family registry (all rules EXPERIMENTAL, none validated on real telemetry)", ""]
    for key, f in FAMILIES.items():
        lines.append(f"== {key}: {f['title']}")
        lines.append(f"   evidence: {f['evidence']}")
        lines.append(f"   read/seen: {', '.join(f['posts'])}")
        lines.append(f"   NOT read: {', '.join(f['unread'])}")
        lines.append("   rules: " + "; ".join(f"{r} [{s}]" for r, s in f["rules"].items()))
        lines.append(f"   primary defenses: {', '.join(f['primary_defense'])}")
        if "note" in f:
            lines.append(f"   note: {f['note']}")
        lines.append("")
    return "\n".join(lines)


def main() -> None:
    print(render())


if __name__ == "__main__":
    main()
