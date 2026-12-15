#!/usr/bin/env python3
"""Turn a Midnight fixture directory into Stellar CLI arguments.

    midnight_args.py <fixture dir> <out dir> [context_decimal]

Writes proof.hex, hints.json (96-byte G1 hints as hex) and statement.json
(U256 values as decimal strings). With a context, statement positions 202/203
(the TravelRuleGate `transfer_id`, a Compact Bytes<32>) are rewritten to that
context, as compliance-gate's CTX_COMPACT_BYTES32 encoding expects:
[last byte, first 31 bytes as a little-endian integer].
"""
import json
import pathlib
import sys

src, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
statement = [int.from_bytes(bytes.fromhex(l.strip()), "little")
             for l in (src / "pi.hex").read_text().split() if l.strip()]
if len(sys.argv) > 3:
    be = int(sys.argv[3].strip('"')).to_bytes(32, "big")
    statement[202] = be[31]
    statement[203] = int.from_bytes(be[:31], "little")
hints = [l.strip() for l in (src / "hints.hex").read_text().split() if l.strip()]
(out / "proof.hex").write_text((src / "proof.bin").read_bytes().hex())
(out / "hints.json").write_text(json.dumps(hints))
(out / "statement.json").write_text(json.dumps([str(v) for v in statement]))
print(f"statement {len(statement)} values, {len(hints)} hints")
