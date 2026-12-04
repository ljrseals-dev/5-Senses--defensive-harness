"""Minimal-telemetry presets for the Recipe 4.1 / 6.1 / 9.1 upgrades (EXPERIMENTAL).

One place to say "log as little as possible". Nothing here does I/O, logs, or opens sockets; it only returns
keyword arguments for the three recipes. Pass them straight through, for example:

    from telemetry_presets import minimal
    p = minimal(id_key=os.urandom(32))
    collector = TelemetryCollector(addr, **p.collector)
    receiver  = ControllerReceiver(path, **p.receiver)
    emitter   = TokenTelemetryEmitter(hmac_key, sha, **p.emitter)
    syslog    = SyslogAdapter(addr, **p.syslog)

What "minimal" means here (each item is a verified option of the upgraded recipes):
  * no 4.1 measurements are emitted unless you name them (the repo's security alerts use 9.1 gauges, not 4.1 samples)
  * request ids are replaced by a keyed hash (collector) or a random per-record id (emitter)
  * timestamps are coarsened (emitter) and syslog carries no hostname or process id
  * the controller log is capped in size, keeps no old files, and is created owner-only
It does NOT make a deployment private by itself: the sink, the SIEM and the host still need their own retention limits.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional


@dataclass(frozen=True)
class Preset:
    collector: Dict[str, object] = field(default_factory=dict)
    receiver: Dict[str, object] = field(default_factory=dict)
    emitter: Dict[str, object] = field(default_factory=dict)
    syslog: Dict[str, object] = field(default_factory=dict)
    emit_kwargs: Dict[str, object] = field(default_factory=dict)   # for TokenTelemetryEmitter.build_record


def standard() -> Preset:
    """The recipes' original behaviour (nothing reduced)."""
    return Preset()


def minimal(id_key: Optional[bytes] = None, ts_resolution_s: int = 60, max_log_bytes: int = 256_000,
            keep_measurements: frozenset = frozenset()) -> Preset:
    """Security-events-only. id_key (>= 16 bytes) enables hashed request ids in the collector.

    keep_measurements: names the 4.1 collector may still emit. Empty by default: the repo's two security
    signals (weight_hash_verified, fast_weight_integrity) are Recipe 9.1 gauges, not 4.1 measurements, so a
    minimal deployment needs no 4.1 samples at all. Add "routing" only if you decide routing entropy is worth
    keeping as a behavioural-backdoor signal (the book proposes it; this repo's alerts do not use it).
    """
    collector: Dict[str, object] = {"measurements": frozenset(keep_measurements)}
    if id_key is not None:
        collector.update(hash_request_ids=True, id_key=id_key)
    return Preset(
        collector=collector,
        receiver={"max_log_bytes": int(max_log_bytes), "keep_files": 0, "max_connections": 4},
        emitter={"ts_resolution_s": int(ts_resolution_s)},
        syslog={"include_identifiers": False},
        emit_kwargs={"anonymise_request_id": True},
    )
