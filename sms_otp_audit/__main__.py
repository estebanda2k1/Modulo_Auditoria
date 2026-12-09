from __future__ import annotations

import argparse
import json
import sys

from . import adapters
from .report import to_markdown
from .runner import audit

EXIT = {"PASS": 0, "WARN": 0, "FAIL": 1, "INCONCLUSIVE": 2}


def _json(path):
    with open(path, encoding="utf-8-sig") as fh:
        return json.load(fh)


def _text(path: str) -> str:
    for enc in ("utf-8-sig", "utf-16", "latin-1"):
        try:
            with open(path, encoding=enc) as fh:
                return fh.read()
        except UnicodeDecodeError:
            continue
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="sms_otp_audit", description="Auditoría de OTP por SMS (NIST SP 800-63B-4)")
    p.add_argument("input", nargs="?", help="JSON de evidencia ya consolidado (opcional)")
    p.add_argument("--target-config", help="JSON con la configuración declarada del sistema (ttl, single_use, storage, rate_limits...)")
    p.add_argument("--generator-manifest", help="Módulo 1: data/manifest.json")
    p.add_argument("--nist-csv", help="CSV con columna alertas_nist (contrato Módulo 1 → 2)")
    p.add_argument("--breaker-json", help="Módulo 2: JSON con {attacks: [...]}")
    p.add_argument("--breaker-console", help="Módulo 2: salida de consola de predictor_secuencias.py guardada en un archivo")
    p.add_argument("--format", choices=["md", "json"], default="md")
    p.add_argument("--only", help="IDs separados por coma, p. ej. GEN-02,LIM-01")
    p.add_argument("-o", "--output", help="archivo de salida (por defecto, stdout)")
    a = p.parse_args(argv)

    # Orden de fusión: lo declarado primero; la evidencia medida por los módulos prevalece.
    sources = [
        (a.input, "entrada", _json),
        (a.target_config, "target-config", _json),
        (a.nist_csv, "nist-csv", adapters.from_nist_alerts_csv),
        (a.generator_manifest, "generator-manifest", lambda f: adapters.from_generator_manifest(_json(f))),
        (a.breaker_json, "breaker-json", lambda f: adapters.from_breaker_json(_json(f))),
        (a.breaker_console, "breaker-console",
         lambda f: adapters.parse_breaker_console(_text(f))),
    ]
    doc, inputs, warnings = {}, [], []
    for path, label, loader in sources:
        if not path:
            continue
        loaded = loader(path)
        if not loaded or loaded == {"predictor": {"attacks": []}}:
            warnings.append(f"La fuente {label} ({path}) no aportó datos reconocibles")
        doc, conflicts = adapters.merge(doc, loaded)
        inputs.append(f"{label}={path}")
        warnings += [f"Conflicto en {k}: {old!r} vs {new!r}; prevalece {label} ({new!r})" for k, old, new in conflicts]
    if not inputs:
        p.error("indica al menos una fuente de datos")

    report = audit(doc, set(a.only.split(",")) if a.only else None, {"inputs": inputs, "warnings": warnings})
    text = json.dumps(report, ensure_ascii=False, indent=2) if a.format == "json" else to_markdown(report)
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text + "\n")
    return EXIT[report["overall"]]


if __name__ == "__main__":
    raise SystemExit(main())
