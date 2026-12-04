# Reference only

`validate_repo.py` and `run_selftests.sh` are copied verbatim from ljrseals-dev/secure-llm. They expect that repository's full layout
(code/, diagrams/, docs/, logs/, assets/, and Recipes 1.1, 2.1 and 12.1), so they will FAIL if run inside this harness.
Use `../validate_target.py` and `../selftests.sh` instead; they check what this target actually contains.
Run the originals from a checkout of the full repository.
