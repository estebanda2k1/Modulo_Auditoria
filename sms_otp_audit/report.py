from __future__ import annotations

ICON = {"PASS": "✅", "WARN": "⚠️", "FAIL": "❌", "INCONCLUSIVE": "❔"}


def to_markdown(r: dict) -> str:
    s = r["summary"]
    out = [
        f"# Auditoría OTP por SMS — {r['system']}",
        f"Base normativa: {r['baseline']} · Generado: {r['generated_at']}",
        f"**Resultado global: {ICON[r['overall']]} {r['overall']}** "
        f"(PASS {s['PASS']} · WARN {s['WARN']} · FAIL {s['FAIL']} · INCONCLUSIVE {s['INCONCLUSIVE']})",
    ]
    if r.get("inputs"):
        out.append("Entradas: " + "; ".join(r["inputs"]))
    out += [f"> ⚠️ {w}" for w in r.get("warnings", [])]
    out += [
        "",
        "| ID | Requisito | Estado |",
        "|---|---|---|",
    ]
    out += [f"| {f['id']} | {f['title']} | {ICON[f['status']]} {f['status']} |" for f in r["findings"]]
    out.append("")
    for f in r["findings"]:
        out.append(f"## {f['id']} — {ICON[f['status']]} {f['status']}")
        out.append(f"{f['title']}")
        out.append(f"- Fuente (PDF): {f['source']}")
        if f["source_extra"] and f["source_extra"] != "—":
            out.append(f"- Fuente adicional (sin verificar en el PDF): {f['source_extra']}")
        out.append(f"- Aplicabilidad: {f['applicability']}")
        out.append(f"- Cómo se verifica: {f['method']}")
        out += [f"- {e}" for e in f["evidence"]]
        if f["missing"]:
            out.append("- Falta: " + ", ".join(f"`{m}`" for m in f["missing"]))
        out.append("")
    return "\n".join(out)
