# sms_otp_audit — prototipo

Módulo de auditoría de OTP por SMS. Base normativa: **NIST SP 800-63B-4 (jul. 2025)**. Solo biblioteca estándar de Python (≥3.10).

## Uso
```bash
python -m sms_otp_audit examples/good.json                 # informe Markdown
python -m sms_otp_audit examples/bad.json --format json -o informe.json
python -m sms_otp_audit mi_sistema.json --only GEN-02,LIM-01,SMS-02
python -m unittest discover -s tests -v
```
Código de salida: `0` PASS/WARN · `1` hay FAIL · `2` INCONCLUSIVE (faltan datos o pruebas).

## Integración con los módulos
```bash
python -m sms_otp_audit \
  --target-config examples/modules/target_config.json \
  --generator-manifest <Protipo-tesis>/data/manifest.json \
  --breaker-json examples/modules/breaker_report.json \
  --nist-csv <dataset con columna alertas_nist>
```
*(También admite `--breaker-console salida_predictor.txt` si el Módulo 2 exporta texto de consola).*

| Fuente | Aporta |
|---|---|
| `manifest.json` (generador) | `otp.digits`, `otp.generator`, `otp.csprng` (solo si reconoce la familia PRNG; si no, queda sin definir) y `sms.channel` (si viene declarado) |
| JSON/consola del rompedor | `predictor.attacks[]` (Markov top-k contra el azar con prueba binomial, α=0.01) |
| CSV con `alertas_nist` | `stats.nist_800_22` |
| `--target-config` (sistema SMS auditado) | `otp.*` (`ttl_seconds`, `single_use`, `atomic_consume`, `storage`), `rate_limits.*`, `sms.*` (controles PSTN/SMS) y pruebas en vivo (`reuse`, `concurrency`, `bruteforce`, `code_regeneration`, `sms_flooding`) |

Orden de fusión: lo declarado primero; la evidencia de los módulos prevalece y los conflictos salen en el informe.
`examples/modules/target_config.json` tiene valores ilustrativos completos para un sistema de OTP por SMS.

## Estados
- **PASS**: cumple y hay evidencia suficiente (config y, donde el checklist lo pide, prueba en vivo o del predictor).
- **WARN**: cumple parcialmente o mantiene riesgo residual (p. ej. `hash_salted` sin pepper, `temporary_lock` en lugar de deshabilitar el autenticador, o no consultar indicadores de SIM swap).
- **FAIL**: incumple un requisito obligatorio (`SHALL`).
- **INCONCLUSIVE**: falta algún campo o prueba (incluyendo ataques sin `success` booleano).

## Esquema JSON de entrada (12 controles: `GEN` × 6, `LIM` × 2, `SMS` × 4)
```text
otp.csprng (bool) · otp.generator (str) · otp.rbg_security_strength_bits (num, opcional)
otp.digits (int) · otp.ttl_seconds (num) · otp.single_use (bool) · otp.atomic_consume (bool)
otp.storage: plaintext | hash_unsalted | hash_salted | hmac | hash_pepper | hash_salted_pepper

rate_limits.verify_attempts (int | null) · rate_limits.persistent (bool) · rate_limits.reset_on_new_code (bool)
rate_limits.on_max_attempts (opcional): disable_authenticator | temporary_lock | none

sms.channel: sms | pstn_sms                 # email se rechaza explícitamente (§3.1.3.1)
sms.preregistered_phone (bool)              # envío exclusivo a teléfono vinculado (§4.1.2)
sms.gateway_tls (bool)                      # enlace cifrado verificador → proveedor SMS (§3.1.3.1)
sms.unrestricted_alternative (bool)         # ofrece TOTP/FIDO2 u otra opción no restringida (§3.1.3.3 / §3.2.9)
sms.subscriber_risk_notice (bool)           # aviso de riesgos de SMS/PSTN al usuario (§3.1.3.3 / §3.2.9)
sms.migration_plan (bool)                   # plan de migración fuera de PSTN (§3.2.9)
sms.phone_change_requires_rebinding (bool)  # cambio de número = nuevo binding (§4.1.2)
sms.sim_swap_check (bool)                   # chequeo de SIM swap / portabilidad (SHOULD en §3.1.3.3; false = WARN)
sms.invalidate_previous_on_resend (bool)    # reenviar SMS invalida el OTP anterior en tránsito
sms.max_sends_per_window (int)              # tope de envíos SMS por ventana (anti-SMS pumping)
sms.resend_cooldown_seconds (num)           # espera mínima entre reenvíos SMS (≥30 s recomendado)

predictor.attacks[]: { type, success (bool), ... }
    type: prediction / markov_topk (u otro ataque al secreto)
          | reuse | concurrency | bruteforce | code_regeneration | sms_flooding
    bruteforce admite attempts_before_block (num)

stats.nist_800_22: { passed (bool), failed_tests (list[str], opcional) }
```

## Controles específicos de OTP por SMS (`SMS-*`)
- **SMS-01**: Canal secundario fuera de banda SMS válido (rechaza `email` e `in_band`), teléfono pre-registrado y TLS hacia el gateway SMS (§3.1.3.1, §4.1.2).
- **SMS-02**: Obligaciones por autenticador restringido PSTN/SMS: ofrecer alternativa no restringida, aviso de riesgos al suscriptor y plan de migración (§3.1.3.3, §3.2.9).
- **SMS-03**: Cambio de número tratado como nuevo *binding* (`SHALL` §4.1.2) y verificación de indicadores de SIM swap / portabilidad (`SHOULD` §3.1.3.3).
- **SMS-04**: Operación segura del envío SMS: invalidación del OTP previo al reenviar, enfriamiento entre envíos y límite contra *SMS pumping* (§3.1.3.2, OWASP ASVS).

## Cómo agregar un requisito
En `sms_otp_audit/checks.py`: función con `@check(CheckSpec(...))` que devuelva `(status, evidencia, faltantes)`; el runner y el informe la recogen solos.
