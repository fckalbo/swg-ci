try:
    from ..pii_redactor import redact_text, set_config as set_redaction_config
except ImportError:
    from pii_redactor import redact_text, set_config as set_redaction_config

__all__ = ["redact_text", "set_redaction_config"]
