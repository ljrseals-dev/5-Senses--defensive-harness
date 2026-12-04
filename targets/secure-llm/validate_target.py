"""Validate the vendored secure-llm target (EXPERIMENTAL).

Adapted from the repository's own assets/validate_repo.py, scoped to the files this target contains.
Checks: provenance hashes match, Python files parse, YAML parses, and the two Kubernetes manifests satisfy the same
security invariants the repository's validator enforces (hardened containers, loopback-only vLLM, tmpfs plaintext volume,
GPU limit, runtime class, default-deny network policy, the two required alerts).
Run:  python validate_target.py        Exit 0 = ok, 1 = problems. Prints problems only; writes nothing.
"""
import ast, hashlib, json, os, sys
import yaml

ROOT = os.path.dirname(os.path.abspath(__file__))
bad = []


def rd(p):
    with open(os.path.join(ROOT, p), encoding="utf-8") as f:
        return f.read()


# 1. provenance: every recorded file exists and its hash matches the record
prov = json.loads(rd("PROVENANCE.json"))
for rel, meta in prov.items():
    path = os.path.join(ROOT, rel)
    if not os.path.exists(path):
        bad.append(f"missing: {rel}")
        continue
    with open(path, "rb") as f:
        if hashlib.sha256(f.read()).hexdigest() != meta["sha256"]:
            bad.append(f"changed since recorded: {rel} (re-run the provenance step if the change was intentional)")

# 2. parse everything
for rel in prov:
    if rel.endswith(".py"):
        try:
            ast.parse(rd(rel))
        except SyntaxError as e:
            bad.append(f"syntax error: {rel}: {e}")
    elif rel.endswith((".yaml", ".yml", ".json")):
        try:
            list(yaml.safe_load_all(rd(rel))) if not rel.endswith(".json") else json.loads(rd(rel))
        except Exception as e:
            bad.append(f"parse error: {rel}: {str(e)[:80]}")


def docs(p):
    return [d for d in yaml.safe_load_all(rd(p)) if d]


# 3. manifest invariants (same checks as the repository's validator)
for p in ("code/recipe_8_1_vllm_cc_deployment.yaml", "code/recipe_11_1_end_to_end_manifest.yaml"):
    try:
        dep = next(d for d in docs(p) if d["kind"] == "Deployment")
        spec = dep["spec"]["template"]["spec"]
        ctrs = spec["initContainers"] + spec["containers"]
        if spec.get("hostNetwork") or spec.get("automountServiceAccountToken") is not False:
            bad.append(f"{p}: hostNetwork or service-account token")
        for c in ctrs:
            sc = c.get("securityContext", {})
            if not (sc.get("readOnlyRootFilesystem") and sc.get("allowPrivilegeEscalation") is False
                    and sc.get("capabilities", {}).get("drop") == ["ALL"]):
                bad.append(f"{p}: container {c['name']} not hardened")
        v = next(c for c in spec["containers"] if c["name"] == "vllm")
        if v["args"][v["args"].index("--host") + 1] != "127.0.0.1":
            bad.append(f"{p}: vLLM not loopback-only")
        mp = next(x for x in spec["volumes"] if x["name"] == "model-plain")
        if mp["emptyDir"].get("medium") != "Memory":
            bad.append(f"{p}: plaintext volume not tmpfs")
        if "nvidia.com/gpu" not in v["resources"]["limits"]:
            bad.append(f"{p}: no GPU limit")
        if not spec.get("runtimeClassName"):
            bad.append(f"{p}: no runtimeClassName")
    except Exception as e:
        bad.append(f"{p}: could not check ({type(e).__name__}: {str(e)[:60]})")
if not any(d["kind"] == "NetworkPolicy" and d["spec"]["podSelector"] == {} for d in docs("code/recipe_8_1_vllm_cc_deployment.yaml")):
    bad.append("recipe 8.1: no default-deny network policy")
names = {r["alert"] for d in docs("code/recipe_11_1_end_to_end_manifest.yaml") if d["kind"] == "PrometheusRule"
         for g in d["spec"]["groups"] for r in g["rules"]}
if names != {"WeightHashVerificationFailed", "FastWeightIntegrityFailed"}:
    bad.append(f"recipe 11.1: expected alerts missing (found {sorted(names)})")

# 4. things the repository's own validator does NOT check, reported as notes (not failures)
notes = []
for p in ("code/recipe_8_1_vllm_cc_deployment.yaml", "code/recipe_11_1_end_to_end_manifest.yaml"):
    imgs = [line.split("image:")[1].strip() for line in rd(p).splitlines() if "image:" in line]
    unpinned = [i for i in imgs if "@sha256:" not in i]
    if unpinned:
        notes.append(f"{p}: {len(unpinned)} of {len(imgs)} images are pinned by tag, not by digest")
print("\n".join(bad) if bad else "[ok] target validation passed")
for n in notes:
    print("[note]", n)
sys.exit(1 if bad else 0)
