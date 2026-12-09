"""Módulo de auditoría de OTP por SMS (prototipo). Base normativa: NIST SP 800-63B-4 (jul. 2025)."""
from .runner import audit

__all__ = ["audit"]
