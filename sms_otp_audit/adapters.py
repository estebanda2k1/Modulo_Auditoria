"""Adaptadores: convierten las salidas de los otros módulos al JSON de entrada de la auditoría.

- Módulo 1 (generador, Jahir13/Protipo-tesis): data/manifest.json y data/dataset_otp.csv
- Módulo 2 (rompedor, OTP-BREAKER/Modulo_Rompedor_Predictor): hoy solo imprime por consola;
  se acepta esa salida (parse_breaker_console) o un JSON con el contrato de `normalize_attacks`.
Ningún adaptador inventa datos: si la fuente no trae un campo, el campo queda ausente
y el check correspondiente da INCONCLUSIVE.
"""
from __future__ import annotations

import csv
import math
import re
from pathlib import Path
from typing import Any

ALPHA = 0.01  # nivel de significancia para declarar que una predicción supera al azar

NON_CSPRNG_TOKENS = ("mersenne", "mt19937", "lcg", "xorshift", "python_random",
                     "math.random", "java.util.random", "cwe-330")
CSPRNG_TOKENS = ("secrets", "urandom", "systemrandom", "securerandom", "cryptgenrandom",
                 "bcryptgenrandom", "getrandom", "chacha20", "hmac_drbg", "ctr_drbg",
                 "hash_drbg", "sp 800-90a")


# ---------- Módulo 1: generador ----------
def from_generator_manifest(m: dict) -> dict:
    gd = m.get("generator_details") or {}
    algo = m.get("algorithm") or gd.get("algorithm")
    family = gd.get("prng_family")
    otp: dict[str, Any] = {}
    if algo:
        otp["generator"] = f"{algo} ({family})" if family else str(algo)
    digits = gd.get("digits", m.get("token_length"))
    if isinstance(digits, int) and not isinstance(digits, bool):
        otp["digits"] = digits
    text = " ".join(str(v).lower() for v in (algo, family, gd.get("cwe_id"), m.get("cwe_reference")) if v)
    if any(t in text for t in NON_CSPRNG_TOKENS):
        otp["csprng"] = False
    elif any(t in text for t in CSPRNG_TOKENS):
        otp["csprng"] = True
    # si no se reconoce la familia, csprng queda sin definir (INCONCLUSIVE), no se adivina
    out: dict[str, Any] = {"otp": otp} if otp else {}
    channel = m.get("delivery_channel") or m.get("channel") or gd.get("delivery_channel") or gd.get("channel")
    if isinstance(channel, str) and channel.strip():
        out["sms"] = {"channel": channel.strip()}
    return out


# ---------- Módulo 1/2: alertas NIST SP 800-22 en el CSV ----------
def from_nist_alerts_csv(path: str | Path) -> dict:
    """Lee la columna `alertas_nist` (contrato Módulo 1 → Módulo 2): vacío/PASS = sin fallas."""
    failed: set[str] = set()
    rows = 0
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames or "alertas_nist" not in reader.fieldnames:
            return {}
        for row in reader:
            rows += 1
            val = (row.get("alertas_nist") or "").strip()
            if val and val.upper() != "PASS":
                failed.update(t.strip() for t in val.split(";") if t.strip())
    if rows == 0:
        return {}
    return {"stats": {"nist_800_22": {"passed": not failed, "failed_tests": sorted(failed), "rows": rows}}}


# ---------- Módulo 2: rompedor ----------
def binom_sf(hits: int, n: int, p: float) -> float:
    """P(X >= hits) para X ~ Binomial(n, p), en espacio logarítmico."""
    if hits <= 0:
        return 1.0
    if hits > n:
        return 0.0
    p = min(max(p, 1e-12), 1 - 1e-12)
    total = 0.0
    for k in range(hits, n + 1):
        logpmf = (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
                  + k * math.log(p) + (n - k) * math.log1p(-p))
        total += math.exp(logpmf)
    return min(total, 1.0)


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def normalize_attacks(items: list[dict]) -> list[dict]:
    """Completa `success` en ataques tipo markov_topk comparando contra el azar.

    Contrato mínimo de un ataque markov_topk:
      {type, samples_evaluated, hits_top_k (o accuracy_top_k), top_k, search_space[, scenario, hits_top_1]}
    Otros tipos (seed_recovery, reuse, bruteforce, ...) se pasan tal cual y deben traer `success`.
    """
    out = []
    for a in items:
        if not isinstance(a, dict):
            continue
        a = dict(a)
        if a.get("type") == "markov_topk" and "success" not in a:
            n, h, k, space = (a.get(x) for x in ("samples_evaluated", "hits_top_k", "top_k", "search_space"))
            acc = a.get("accuracy_top_k")
            if h is None and _is_int(n) and isinstance(acc, (int, float)) and not isinstance(acc, bool):
                h = round(float(acc) / 100 * n)
                a["hits_top_k"] = h
            if all(_is_int(v) for v in (n, h, k, space)) and n > 0 and space > 0 and h >= 0:
                p = k / space
                pv = binom_sf(h, n, p)
                a["p_value"] = pv
                a["success"] = pv < ALPHA
                a["details"] = (f"top-{k}: {h}/{n} aciertos vs azar {p * 100:.4f}% "
                                f"(p={pv:.3g}, α={ALPHA})")
        out.append(a)
    return out


def parse_breaker_console(text: str) -> dict:
    """Parsea el 'REPORTE DE RUPTURA' que imprime predictor_secuencias.py (formato actual)."""
    attacks = []
    for block in re.split(r"REPORTE DE RUPTURA:\s*", text)[1:]:
        name = block.splitlines()[0].strip()
        n = re.search(r"Muestras de prueba:\s*(\d+)", block)
        space = re.search(r"de ([\d.,]+) a (\d+) candidatos", block)
        a1 = re.search(r"Accuracy Top-1 [^:]*:\s*([\d.]+)%", block)
        ak = re.search(r"Accuracy Top-(\d+) \(en ventana\):\s*([\d.]+)%", block)
        if not (n and space and a1 and ak):
            continue
        n_i = int(n.group(1))
        attacks.append({
            "type": "markov_topk", "scenario": name, "samples_evaluated": n_i,
            "search_space": int(re.sub(r"[.,]", "", space.group(1))), "top_k": int(ak.group(1)),
            "hits_top_k": round(float(ak.group(2)) / 100 * n_i),
            "hits_top_1": round(float(a1.group(1)) / 100 * n_i),
        })
    return {"predictor": {"attacks": normalize_attacks(attacks)}}


def from_breaker_json(rep: dict | list) -> dict:
    raw = rep if isinstance(rep, list) else rep.get("attacks", []) if isinstance(rep, dict) else []
    return {"predictor": {"attacks": normalize_attacks(raw)}}


# ---------- combinación ----------
def merge(base: dict, extra: dict, path: str = "") -> tuple[dict, list[tuple[str, Any, Any]]]:
    """Fusión profunda. Listas se concatenan; en conflicto escalar prevalece `extra` y se reporta."""
    out = dict(base)
    conflicts: list[tuple[str, Any, Any]] = []
    for k, v in extra.items():
        if k.startswith("_"):
            continue
        p = f"{path}.{k}" if path else k
        if isinstance(out.get(k), dict) and isinstance(v, dict):
            out[k], c = merge(out[k], v, p)
            conflicts += c
        elif isinstance(out.get(k), list) and isinstance(v, list):
            out[k] = out[k] + v
        else:
            if k in out and out[k] != v:
                conflicts.append((p, out[k], v))
            out[k] = v
    return out, conflicts
