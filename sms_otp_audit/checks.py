"""Checklist de auditoría. Para agregar un requisito: escribir una función y decorarla con @check(CheckSpec(...))."""
from __future__ import annotations

import math
from typing import Any, Callable

from .models import CheckSpec, Finding, Status

MISSING = object()
MAX_TTL_SECONDS = 600       # 800-63B-4 §3.1.3.2: inválido si no se completa en 10 minutos
MIN_DIGITS = 6              # 800-63B-4 §3.1.3.2: al menos seis dígitos decimales
MAX_FAILED_ATTEMPTS = 100   # 800-63B-4 §3.2.2: cota superior de fallos consecutivos
MIN_RBG_STRENGTH = 112      # 800-63B-4 §3.2.12: 112 bits (SP 800-131A a la fecha)
MIN_RESEND_COOLDOWN = 30    # Enfriamiento mínimo recomendado entre reenvíos SMS (s)
MAX_SENDS_PER_WINDOW = 20   # Cota operativa para detectar riesgo de SMS pumping

# Heurística: generadores no criptográficos frecuentes. Complementa (no reemplaza) a otp.csprng.
WEAK_GENERATORS = ("math.random", "java.util.random", "random.random", "mersenne",
                   "mt19937", "lcg", "rand(", "srand", "time(", "timestamp")
# Tipos de ataque del predictor que NO son de predicción del secreto.
NON_PREDICTION = {"reuse", "bruteforce", "concurrency", "code_regeneration", "sms_flooding"}

REGISTRY: list[tuple[CheckSpec, Callable[[dict], Finding]]] = []


# ---------- utilidades ----------
def get(doc: dict, path: str) -> Any:
    cur: Any = doc
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return MISSING
    return cur


def attacks(doc: dict, type_: str) -> list[dict]:
    raw = get(doc, "predictor.attacks")
    if not isinstance(raw, list):
        return []
    return [a for a in raw if isinstance(a, dict) and a.get("type") == type_]


def prediction_attacks(doc: dict) -> list[dict]:
    raw = get(doc, "predictor.attacks")
    if not isinstance(raw, list):
        return []
    return [a for a in raw if isinstance(a, dict) and a.get("type") not in NON_PREDICTION]


def is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _resolve(fails: list[str], warns: list[str], missing: list[str], oks: list[str]):
    if fails:
        return Status.FAIL, [f"✗ {m}" for m in fails] + [f"! {m}" for m in warns] + [f"✓ {m}" for m in oks], missing
    if missing:
        return Status.INCONCLUSIVE, [f"! {m}" for m in warns] + [f"✓ {m}" for m in oks], missing
    if warns:
        return Status.WARN, [f"! {m}" for m in warns] + [f"✓ {m}" for m in oks], missing
    return Status.PASS, [f"✓ {m}" for m in oks], missing


def check(spec: CheckSpec):
    def deco(fn: Callable[[dict], tuple]):
        def run(doc: dict) -> Finding:
            status, evidence, missing = fn(doc)
            return Finding(spec, status, evidence, missing)
        REGISTRY.append((spec, run))
        return fn
    return deco


# ---------- GEN ----------
@check(CheckSpec(
    "GEN-01", "Secreto generado con un generador de bits aleatorios aprobado (CSPRNG)",
    "800-63B-4 §3.1.3.2 y §3.2.12 (RBG aprobado, ≥112 bits de fuerza de seguridad)",
    "RFC 4226 §7.5 y R5 (analogía)",
    "Directa (800-63B-4); analogía (RFC 4226)",
    "Generador declarado + resultado del predictor + pruebas SP 800-22",
    ("otp.csprng", "otp.generator", "predictor.attacks[]", "stats.nist_800_22",
     "otp.rbg_security_strength_bits (opcional)")))
def gen01(doc):
    fails, warns, missing, oks = [], [], [], []
    csprng, gen = get(doc, "otp.csprng"), get(doc, "otp.generator")
    if csprng is MISSING:
        missing.append("otp.csprng")
    elif csprng is True:
        oks.append("Declara uso de CSPRNG")
    else:
        fails.append("otp.csprng no es true: el secreto no proviene de un RBG aprobado")
    if gen is MISSING:
        missing.append("otp.generator")
    elif any(w in str(gen).lower() for w in WEAK_GENERATORS):
        fails.append(f"Generador '{gen}' es no criptográfico")
    else:
        oks.append(f"Generador declarado: {gen}")
    strength = get(doc, "otp.rbg_security_strength_bits")
    if strength is not MISSING:
        if is_num(strength) and strength >= MIN_RBG_STRENGTH:
            oks.append(f"Fuerza de seguridad del RBG: {strength} bits (≥{MIN_RBG_STRENGTH})")
        else:
            fails.append(f"Fuerza de seguridad del RBG {strength!r} < {MIN_RBG_STRENGTH} bits")
    pred = prediction_attacks(doc)
    if not pred:
        missing.append("predictor.attacks[] con ataques de predicción")
    else:
        broken = [str(a.get("type")) for a in pred if a.get("success") is True]
        if broken:
            fails.append(f"El predictor logró predecir el secreto ({', '.join(broken)})")
        elif any(not isinstance(a.get("success"), bool) for a in pred):
            missing.append("predictor.attacks[].success (bool)")
        else:
            oks.append(f"{len(pred)} ataque(s) de predicción sin éxito")
    stats = get(doc, "stats.nist_800_22")
    if stats is MISSING:
        missing.append("stats.nist_800_22")
    elif isinstance(stats, dict) and stats.get("passed") is True:
        oks.append("Pruebas SP 800-22 aprobadas")
    elif isinstance(stats, dict) and stats.get("passed") is False:
        failed = stats.get("failed_tests") or []
        fails.append("Pruebas SP 800-22 no aprobadas" + (f": {', '.join(failed)}" if failed else ""))
    else:
        missing.append("stats.nist_800_22.passed (bool)")
    return _resolve(fails, warns, missing, oks)


@check(CheckSpec(
    "GEN-02", "Longitud mínima de 6 dígitos decimales",
    "800-63B-4 §3.1.3.2", "RFC 4226 §5.3 y R4 (analogía)",
    "Directa / analogía", "Valor configurado", ("otp.digits",)))
def gen02(doc):
    d = get(doc, "otp.digits")
    if d is MISSING:
        return Status.INCONCLUSIVE, [], ["otp.digits"]
    if not is_int(d):
        return Status.FAIL, [f"✗ otp.digits no es entero: {d!r}"], []
    bits = f"≈{d * math.log2(10):.1f} bits" if d > 0 else "n/a"
    if d >= MIN_DIGITS:
        return Status.PASS, [f"✓ {d} dígitos ({bits}) ≥ {MIN_DIGITS}"], []
    return Status.FAIL, [f"✗ {d} dígitos < {MIN_DIGITS}"], []


@check(CheckSpec(
    "GEN-04", "Expiración máxima de 10 minutos",
    "800-63B-4 §3.1.3.2", "RFC 6238 §5.2 (analogía)",
    "Directa / analogía", "TTL configurado vs. caso de uso", ("otp.ttl_seconds",)))
def gen04(doc):
    ttl = get(doc, "otp.ttl_seconds")
    if ttl is MISSING:
        return Status.INCONCLUSIVE, [], ["otp.ttl_seconds"]
    if not is_num(ttl) or ttl <= 0:
        return Status.FAIL, [f"✗ otp.ttl_seconds inválido: {ttl!r}"], []
    if ttl > MAX_TTL_SECONDS:
        return Status.FAIL, [f"✗ TTL {ttl}s > {MAX_TTL_SECONDS}s"], []
    return Status.PASS, [f"✓ TTL {ttl}s ≤ {MAX_TTL_SECONDS}s"], []


@check(CheckSpec(
    "GEN-05", "Código aceptado una sola vez",
    "800-63B-4 §3.1.3.2 y §3.2.7 (resistencia a repetición)", "RFC 6238 §5.2 (analogía)",
    "Directa / analogía", "Config + prueba de reutilización del predictor",
    ("otp.single_use", "predictor.attacks[type=reuse]")))
def gen05(doc):
    fails, missing, oks = [], [], []
    su = get(doc, "otp.single_use")
    if su is MISSING:
        missing.append("otp.single_use")
    elif su is True:
        oks.append("Configurado como un solo uso")
    else:
        fails.append("otp.single_use no es true")
    reuse = attacks(doc, "reuse")
    if not reuse:
        missing.append("predictor.attacks[type=reuse]")
    elif any(a.get("success") is True for a in reuse):
        fails.append("El predictor logró reutilizar un código ya consumido")
    elif any(not isinstance(a.get("success"), bool) for a in reuse):
        missing.append("predictor.attacks[type=reuse].success (bool)")
    else:
        oks.append("Prueba de reutilización rechazada")
    return _resolve(fails, [], missing, oks)


@check(CheckSpec(
    "GEN-06", "Consumo atómico (sin condiciones de carrera)",
    "— (no está en 800-63B-4; el PDF solo exige un uso, §3.1.3.2)",
    "OWASP (buena práctica); RFC 6238 §5.2 por analogía",
    "Analogía", "Config + prueba de concurrencia",
    ("otp.atomic_consume", "predictor.attacks[type=concurrency]")))
def gen06(doc):
    fails, missing, oks = [], [], []
    ac = get(doc, "otp.atomic_consume")
    if ac is MISSING:
        missing.append("otp.atomic_consume")
    elif ac is True:
        oks.append("Consumo atómico declarado")
    else:
        fails.append("otp.atomic_consume no es true")
    conc = attacks(doc, "concurrency")
    if not conc:
        missing.append("predictor.attacks[type=concurrency]")
    elif any(a.get("success") is True for a in conc):
        fails.append("Verificaciones concurrentes aceptaron el mismo código más de una vez")
    elif any(not isinstance(a.get("success"), bool) for a in conc):
        missing.append("predictor.attacks[type=concurrency].success (bool)")
    else:
        oks.append("Prueba de concurrencia: una sola aceptación")
    return _resolve(fails, [], missing, oks)


STORAGE_RULES = {
    "plaintext": (Status.FAIL, "Código almacenado en claro"),
    "hash_unsalted": (Status.FAIL, "Hash sin sal ni clave: con 10^6 combinaciones se invierte al instante"),
    "hash_salted": (Status.WARN, "Hash con sal pero sin pepper/HMAC: si se filtra la BD, 10^6 candidatos se prueban por fuerza bruta offline"),
    "hmac": (Status.PASS, "Hash con clave (HMAC) fuera de la BD"),
    "hash_pepper": (Status.PASS, "Hash con pepper fuera de la BD"),
    "hash_salted_pepper": (Status.PASS, "Hash con sal y pepper fuera de la BD"),
}


@check(CheckSpec(
    "GEN-08", "Código almacenado con hash (y pepper/sal), nunca en claro",
    "800-63B-4 no lo exige para secretos fuera de banda; sí para contraseñas (§3.1.1.2) y look-up secrets (§3.1.2)",
    "OWASP",
    "Complementaria (analogía)", "Revisión del esquema de BD",
    ("otp.storage ∈ {plaintext, hash_unsalted, hash_salted, hmac, hash_pepper, hash_salted_pepper}",)))
def gen08(doc):
    s = get(doc, "otp.storage")
    if s is MISSING:
        return Status.INCONCLUSIVE, [], ["otp.storage"]
    rule = STORAGE_RULES.get(str(s).lower())
    if rule is None:
        return Status.INCONCLUSIVE, [f"! Valor no reconocido: {s!r}"], ["otp.storage con valor válido"]
    status, msg = rule
    mark = {"PASS": "✓", "WARN": "!", "FAIL": "✗"}[status.value]
    return status, [f"{mark} {msg}"], []


LOCKOUT_ACTIONS = {
    "disable_authenticator": (Status.PASS, "Al agotar el límite se deshabilita el autenticador y exige re-binding (§3.2.2)"),
    "temporary_lock": (Status.WARN, "Solo aplica bloqueo temporal al agotar intentos; §3.2.2 pide deshabilitar el autenticador"),
    "none": (Status.FAIL, "No deshabilita ni bloquea el autenticador al agotar el límite de fallos"),
}


# ---------- LIM ----------
@check(CheckSpec(
    "LIM-01", "Límite de intentos fallidos de verificación (≤100 consecutivos; obligatorio si el secreto tiene <64 bits)",
    "800-63B-4 §3.1.3.2 y §3.2.2", "RFC 4226 §7.3 (analogía)",
    "Directa / analogía", "Valor configurado + intento de fuerza bruta del predictor",
    ("rate_limits.verify_attempts", "predictor.attacks[type=bruteforce]",
     "rate_limits.on_max_attempts (opcional)")))
def lim01(doc):
    fails, warns, missing, oks = [], [], [], []
    va = get(doc, "rate_limits.verify_attempts")
    if va is MISSING:
        missing.append("rate_limits.verify_attempts")
    elif not is_int(va) or va <= 0:
        fails.append(f"Sin límite o valor inválido: {va!r}")
    elif va > MAX_FAILED_ATTEMPTS:
        fails.append(f"Límite {va} > {MAX_FAILED_ATTEMPTS}")
    else:
        oks.append(f"Límite configurado: {va} (≤{MAX_FAILED_ATTEMPTS})")
    action = get(doc, "rate_limits.on_max_attempts")
    if action is not MISSING:
        act_rule = LOCKOUT_ACTIONS.get(str(action).lower())
        if act_rule is None:
            missing.append("rate_limits.on_max_attempts con valor válido")
        elif act_rule[0] is Status.PASS:
            oks.append(act_rule[1])
        elif act_rule[0] is Status.WARN:
            warns.append(act_rule[1])
        else:
            fails.append(act_rule[1])
    d = get(doc, "otp.digits")
    if is_int(d) and d > 0:
        bits = d * math.log2(10)
        oks.append(f"Secreto ≈{bits:.1f} bits: límite {'obligatorio' if bits < 64 else 'no exigido por §3.1.3.2'}")
    bf = attacks(doc, "bruteforce")
    if not bf:
        missing.append("predictor.attacks[type=bruteforce]")
    else:
        bad = False
        for a in bf:
            ab = a.get("attempts_before_block")
            if a.get("success") is True:
                fails.append("La fuerza bruta adivinó el código")
                bad = True
            elif is_num(ab) and ab > MAX_FAILED_ATTEMPTS:
                fails.append(f"El bloqueo ocurrió tras {ab} intentos (> {MAX_FAILED_ATTEMPTS})")
                bad = True
        if not bad:
            if any(not isinstance(a.get("success"), bool) for a in bf):
                missing.append("predictor.attacks[type=bruteforce].success (bool)")
            else:
                oks.append("Fuerza bruta bloqueada dentro del límite")
    return _resolve(fails, warns, missing, oks)


@check(CheckSpec(
    "LIM-03", "Contadores persistentes entre sesiones e instancias; pedir un código nuevo no reinicia los fallos",
    "800-63B-4 §3.1.3.2 (\"Generating a new authentication secret SHALL NOT reset the failed authentication count\") y §3.2.2",
    "—",
    "Directa (reset_on_new_code); por interpretación (persistencia entre sesiones/instancias)",
    "Revisión de arquitectura + prueba del predictor",
    ("rate_limits.persistent", "rate_limits.reset_on_new_code", "predictor.attacks[type=code_regeneration]")))
def lim03(doc):
    fails, missing, oks = [], [], []
    rn = get(doc, "rate_limits.reset_on_new_code")
    if rn is MISSING:
        missing.append("rate_limits.reset_on_new_code")
    elif rn is False:
        oks.append("Un código nuevo no reinicia el contador")
    else:
        fails.append("Un código nuevo reinicia el contador (incumple §3.1.3.2)")
    p = get(doc, "rate_limits.persistent")
    if p is MISSING:
        missing.append("rate_limits.persistent")
    elif p is True:
        oks.append("Contador persistente entre sesiones/instancias")
    else:
        fails.append("Contador no persistente: evadible cambiando de sesión o instancia")
    regen = attacks(doc, "code_regeneration")
    if not regen:
        missing.append("predictor.attacks[type=code_regeneration]")
    elif any(a.get("success") is True for a in regen):
        fails.append("El predictor evadió el límite regenerando códigos")
    elif any(not isinstance(a.get("success"), bool) for a in regen):
        missing.append("predictor.attacks[type=code_regeneration].success (bool)")
    else:
        oks.append("Regenerar códigos no evade el límite")
    return _resolve(fails, [], missing, oks)


# ---------- SMS / PSTN ----------
@check(CheckSpec(
    "SMS-01", "Canal secundario SMS fuera de banda válido, número pre-registrado y enlace cifrado al gateway",
    "800-63B-4 §3.1.3.1 (canal secundario OOB; email prohibido) y §4.1.2 (teléfono pre-registrado)",
    "OWASP ASVS V2.8",
    "Directa (800-63B-4)",
    "Revisión del canal de entrega, origen del número destino y transporte hacia proveedor SMS",
    ("sms.channel", "sms.preregistered_phone", "sms.gateway_tls")))
def sms01(doc):
    fails, missing, oks = [], [], []
    ch = get(doc, "sms.channel")
    if ch is MISSING:
        missing.append("sms.channel")
    else:
        ch_norm = str(ch).strip().lower()
        if ch_norm in ("sms", "pstn_sms"):
            oks.append(f"Canal fuera de banda declarado: {ch} (PSTN)")
        elif ch_norm == "email":
            fails.append("El correo electrónico NO es válido como canal fuera de banda (§3.1.3.1)")
        else:
            fails.append(f"Canal '{ch}' no es un canal secundario SMS válido")
    pre = get(doc, "sms.preregistered_phone")
    if pre is MISSING:
        missing.append("sms.preregistered_phone")
    elif pre is True:
        oks.append("Envío exclusivo al número telefónico pre-registrado del suscriptor")
    else:
        fails.append("El número telefónico destino no exige pre-registro previo en la cuenta")
    tls = get(doc, "sms.gateway_tls")
    if tls is MISSING:
        missing.append("sms.gateway_tls")
    elif tls is True:
        oks.append("Comunicación verificador → proveedor SMS protegida con TLS aprobado")
    else:
        fails.append("Enlace hacia el proveedor/gateway SMS sin cifrado aprobado (§3.1.3.1)")
    return _resolve(fails, [], missing, oks)


@check(CheckSpec(
    "SMS-02", "Condiciones obligatorias por autenticador restringido PSTN/SMS (alternativa, aviso de riesgos y plan de migración)",
    "800-63B-4 §3.1.3.3 y §3.2.9 (autenticadores restringidos)",
    "—",
    "Directa (800-63B-4)",
    "Verificación de oferta de autenticador no restringido, aviso al usuario y plan documental de migración",
    ("sms.unrestricted_alternative", "sms.subscriber_risk_notice", "sms.migration_plan")))
def sms02(doc):
    fails, missing, oks = [], [], []
    alt = get(doc, "sms.unrestricted_alternative")
    if alt is MISSING:
        missing.append("sms.unrestricted_alternative")
    elif alt is True:
        oks.append("Se ofrece al menos un autenticador alternativo no restringido (p. ej. TOTP/FIDO2)")
    else:
        fails.append("No se ofrece autenticador alternativo no restringido (§3.1.3.3 / §3.2.9)")
    notice = get(doc, "sms.subscriber_risk_notice")
    if notice is MISSING:
        missing.append("sms.subscriber_risk_notice")
    elif notice is True:
        oks.append("Se notifica al suscriptor sobre los riesgos de seguridad de SMS/PSTN y las alternativas")
    else:
        fails.append("Falta aviso claro al suscriptor sobre los riesgos de SMS/PSTN (§3.1.3.3 / §3.2.9)")
    plan = get(doc, "sms.migration_plan")
    if plan is MISSING:
        missing.append("sms.migration_plan")
    elif plan is True:
        oks.append("Existe plan de migración documentado ante retiro de PSTN")
    else:
        fails.append("Sin plan de migración documentado para autenticador restringido PSTN (§3.2.9)")
    return _resolve(fails, [], missing, oks)


@check(CheckSpec(
    "SMS-03", "Mitigación de SIM swap, portabilidad numérica y cambio seguro de teléfono vinculado",
    "800-63B-4 §3.1.3.3 (indicadores de riesgo PSTN) y §4.1.2 (cambio de número como nuevo binding)",
    "OWASP",
    "Directa (SHALL en §4.1.2; SHOULD en §3.1.3.3)",
    "Revisión del flujo de cambio de número e integración de señales de cambio de SIM/portabilidad",
    ("sms.phone_change_requires_rebinding", "sms.sim_swap_check")))
def sms03(doc):
    fails, warns, missing, oks = [], [], [], []
    rebind = get(doc, "sms.phone_change_requires_rebinding")
    if rebind is MISSING:
        missing.append("sms.phone_change_requires_rebinding")
    elif rebind is True:
        oks.append("Actualizar el teléfono se gestiona como nuevo binding autenticado (§4.1.2)")
    else:
        fails.append("Cambiar el número telefónico no exige proceso de nuevo binding (§4.1.2)")
    sim = get(doc, "sms.sim_swap_check")
    if sim is MISSING:
        missing.append("sms.sim_swap_check")
    elif sim is True:
        oks.append("Consulta indicadores de riesgo (SIM swap / portabilidad) antes de enviar SMS")
    elif sim is False:
        warns.append("No verifica indicadores de SIM swap o portabilidad antes de enviar el SMS (SHOULD en §3.1.3.3)")
    else:
        fails.append(f"sms.sim_swap_check inválido: {sim!r}")
    return _resolve(fails, warns, missing, oks)


@check(CheckSpec(
    "SMS-04", "Control de envío SMS: invalidación al reenviar, enfriamiento y límite contra SMS pumping",
    "800-63B-4 §3.1.3.2 (gestión de secretos efímeros fuera de banda)",
    "OWASP ASVS (invalidación de OTP previo en tránsito y límite de despacho SMS)",
    "Complementaria (operación segura del canal SMS)",
    "Configuración de reenvío SMS + prueba de inundación de envíos (opcional)",
    ("sms.invalidate_previous_on_resend", "sms.max_sends_per_window",
     "sms.resend_cooldown_seconds", "predictor.attacks[type=sms_flooding] (opcional)")))
def sms04(doc):
    fails, warns, missing, oks = [], [], [], []
    inv = get(doc, "sms.invalidate_previous_on_resend")
    if inv is MISSING:
        missing.append("sms.invalidate_previous_on_resend")
    elif inv is True:
        oks.append("Al reenviar un SMS se invalida de inmediato el código anterior")
    else:
        fails.append("Los códigos SMS anteriores siguen válidos tras emitir uno nuevo")
    ms = get(doc, "sms.max_sends_per_window")
    if ms is MISSING:
        missing.append("sms.max_sends_per_window")
    elif not is_int(ms) or ms <= 0:
        fails.append(f"Sin tope de envíos SMS por ventana: {ms!r}")
    elif ms > MAX_SENDS_PER_WINDOW:
        warns.append(f"Tope de envíos SMS elevado ({ms} > {MAX_SENDS_PER_WINDOW}): exposición a SMS pumping")
    else:
        oks.append(f"Tope de envíos SMS por ventana: {ms} (≤{MAX_SENDS_PER_WINDOW})")
    cd = get(doc, "sms.resend_cooldown_seconds")
    if cd is MISSING:
        missing.append("sms.resend_cooldown_seconds")
    elif not is_num(cd) or cd <= 0:
        fails.append(f"Sin tiempo de enfriamiento entre reenvíos SMS: {cd!r}")
    elif cd < MIN_RESEND_COOLDOWN:
        warns.append(f"Enfriamiento entre reenvíos SMS corto ({cd}s < {MIN_RESEND_COOLDOWN}s)")
    else:
        oks.append(f"Enfriamiento entre reenvíos SMS: {cd}s (≥{MIN_RESEND_COOLDOWN}s)")
    flood = attacks(doc, "sms_flooding")
    if flood:
        if any(a.get("success") is True for a in flood):
            fails.append("La prueba en vivo logró abusar del envío masivo de SMS (SMS pumping/flooding)")
        elif any(not isinstance(a.get("success"), bool) for a in flood):
            missing.append("predictor.attacks[type=sms_flooding].success (bool)")
        else:
            oks.append("Prueba de inundación de envíos SMS bloqueada")
    return _resolve(fails, warns, missing, oks)
