#!/usr/bin/env python3
"""Import the cleaned 2026 protocol control set into the CheeseWAF tree.

The source package is intentionally supplied by the caller. This importer only
copies the already-cleaned, generated normal controls, validates their shape,
and writes deterministic gzip JSONL plus a provenance manifest. It does not
call a model, fetch a URL, or infer attack labels.
"""

from __future__ import annotations

import argparse
import base64
import collections
import gzip
import hashlib
import itertools
import json
import os
import pathlib
import tempfile
from typing import Any, Iterable


EXPECTED_APPS = {
    "rest",
    "json",
    "websocket",
    "graphql",
    "static",
    "form",
    "soap",
    "multipart",
    "grpc",
}
SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie"}
REQUIRED_FIELDS = {"event_id", "app_family", "method", "target", "headers", "body", "body_encoding", "version"}


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_write(path: pathlib.Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as handle:
        temporary = pathlib.Path(handle.name)
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def atomic_write_gzip(path: pathlib.Path, rows: Iterable[dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as raw:
        temporary = pathlib.Path(raw.name)
    count = 0
    try:
        with temporary.open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as compressed:
            for row in rows:
                line = json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
                compressed.write(line)
                count += 1
            compressed.flush()
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
    return count


def normalize_row(raw: dict[str, Any], line_no: int) -> dict[str, Any]:
    missing = REQUIRED_FIELDS - raw.keys()
    if missing:
        raise ValueError(f"line {line_no}: missing fields: {', '.join(sorted(missing))}")
    if raw.get("origin") != "generated_control":
        raise ValueError(f"line {line_no}: origin must be generated_control")
    app = str(raw["app_family"]).strip().lower()
    if app not in EXPECTED_APPS:
        raise ValueError(f"line {line_no}: unexpected app_family {app!r}")
    method = str(raw["method"]).strip().upper()
    target = str(raw["target"])
    if not method or not target.startswith("/"):
        raise ValueError(f"line {line_no}: method/target is not a local protocol control")
    headers = raw["headers"]
    if not isinstance(headers, dict):
        raise ValueError(f"line {line_no}: headers must be an object")
    lowered = {str(name).strip().lower() for name in headers}
    if lowered & SENSITIVE_HEADERS:
        raise ValueError(f"line {line_no}: sensitive header present: {sorted(lowered & SENSITIVE_HEADERS)}")
    encoding = str(raw["body_encoding"]).strip().lower()
    body = raw["body"]
    if not isinstance(body, str):
        raise ValueError(f"line {line_no}: body must be a string")
    if encoding == "base64":
        try:
            base64.b64decode(body, validate=True)
        except Exception as exc:  # pragma: no cover - error detail is enough
            raise ValueError(f"line {line_no}: invalid base64 body: {exc}") from exc
    elif encoding != "utf8":
        raise ValueError(f"line {line_no}: unsupported body_encoding {encoding!r}")
    if not isinstance(raw["version"], str) or not raw["version"].strip():
        raise ValueError(f"line {line_no}: version must be a nonempty string")
    if "ws_message" not in raw:
        raise ValueError(f"line {line_no}: ws_message field is required for protocol coverage")
    if raw["ws_message"] is not None and not isinstance(raw["ws_message"], str):
        raise ValueError(f"line {line_no}: ws_message must be a string or null")

    # Keep only the stable, non-sensitive control schema. Timestamps and source
    # labels are retained for provenance but never become WAF prediction input.
    return {
        "app_family": app,
        "authority": str(raw["authority"]),
        "body": body,
        "body_encoding": encoding,
        "event_id": str(raw["event_id"]),
        "generated_at": str(raw["generated_at"]),
        "headers": {str(k).lower(): str(v) for k, v in sorted(headers.items())},
        "method": method,
        "origin": "generated_control",
        "strict_decision": str(raw["strict_decision"]),
        "target": target,
        "version": raw["version"],
        "ws_message": raw["ws_message"],
    }


def rows_from_source(source: pathlib.Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    apps: collections.Counter[str] = collections.Counter()
    versions: collections.Counter[str] = collections.Counter()
    encodings: collections.Counter[str] = collections.Counter()
    decisions: collections.Counter[str] = collections.Counter()
    with gzip.open(source, "rt", encoding="utf-8", newline="") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"line {line_no}: invalid JSON: {exc}") from exc
            if not isinstance(raw, dict):
                raise ValueError(f"line {line_no}: record must be an object")
            row = normalize_row(raw, line_no)
            rows.append(row)
            apps[row["app_family"]] += 1
            versions[row["version"]] += 1
            encodings[row["body_encoding"]] += 1
            decisions[row["strict_decision"]] += 1
    if not rows:
        raise ValueError("source has no records")
    summary = {
        "records": len(rows),
        "app_family_counts": dict(sorted(apps.items())),
        "version_counts": dict(sorted(versions.items())),
        "body_encoding_counts": dict(sorted(encodings.items())),
        "strict_decision_counts": dict(sorted(decisions.items())),
    }
    return rows, summary


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=pathlib.Path, help="cleaned normal_requests.jsonl.gz")
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=pathlib.Path("internal/engine/semantic/testdata/waf2026_normal_controls.jsonl.gz"),
    )
    parser.add_argument(
        "--manifest",
        type=pathlib.Path,
        default=pathlib.Path("internal/engine/semantic/testdata/waf2026_normal_controls.manifest.json"),
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    source = args.source.resolve()
    if not source.is_file():
        raise SystemExit(f"source does not exist: {source}")
    if source.suffix != ".gz":
        raise SystemExit("source must be a gzip JSONL file")
    output = args.output
    manifest = args.manifest
    paths = (source, output.resolve(), manifest.resolve())
    for left, right in itertools.combinations(paths, 2):
        # Resolve aliases even for new files; samefile also catches existing hard links.
        if (left == right or left in right.parents or right in left.parents
                or (left.exists() and right.exists() and left.samefile(right))):
            raise SystemExit("--source, --output and --manifest must be distinct, non-overlapping files")
    try:
        rows, summary = rows_from_source(source)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    source_sha256 = sha256_file(source)
    written = atomic_write_gzip(output, rows)
    if written != summary["records"]:
        raise SystemExit(f"wrote {written} rows, expected {summary['records']}")
    manifest_payload = {
        "schema": "cheesewaf.waf2026.normal-controls.v1",
        "source": "2026 WAF cleaned protocol-control package",
        "source_filename": source.name,
        "source_sha256": source_sha256,
        "output_filename": output.name,
        "output_sha256": sha256_file(output),
        "label": "benign_control_only",
        "model_labels_used": False,
        "notes": [
            "Generated protocol controls are for compatibility and false-positive checks.",
            "They are not production traffic and do not provide attack ground truth.",
            "WebSocket and gRPC rows remain protocol fixtures; semantic HTTP baseline skips them.",
        ],
        **summary,
    }
    atomic_write(manifest, (json.dumps(manifest_payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({"output": str(output), "manifest": str(manifest), **summary}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
