# Principles

- **Defensive only, lab-bound.** Run anything executable only in an isolated, snapshotted VM with no production network.
- **Minimal logging and telemetry.** The harness adds no logging of its own. Default scripts print to the screen and write nothing persistent. The with-logs scripts are optional and clearly labeled. Never log content or identifiers.
- **Evidence over claims.** Every rule is experimental. Anything not run is marked unvalidated.
- **Primary defenses:** application control, memory-behavior telemetry, per-process correlation. Algorithm-specific signatures are rejected.
