"""Prints the family/evidence/rule-status table to the screen. Writes nothing."""
from harness.families import FAMILIES


def main():
    print("DEFENSIVE HARNESS v2: family registry (all rules EXPERIMENTAL, none validated on real telemetry)\n")
    for k, f in FAMILIES.items():
        print(f"== {k}: {f['title']}")
        print(f"   evidence: {f['evidence']}")
        print(f"   read/seen: {', '.join(f['posts'])}")
        print(f"   NOT read: {', '.join(f['unread'])}")
        print("   rules: " + "; ".join(f"{r} [{s}]" for r, s in f["rules"].items()))
        print(f"   primary defenses: {', '.join(f['primary_defense'])}")
        if "note" in f:
            print(f"   note: {f['note']}")
        print()


if __name__ == "__main__":
    main()
