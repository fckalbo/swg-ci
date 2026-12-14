"""Block-message texts (EN / FR / AR). Plain data, no logic."""

_THING = {
    "card_number": {"en": "a card number", "fr": "un numéro de carte", "ar": "رقم بطاقة"},
    "bank_account": {"en": "bank account details", "fr": "des coordonnées bancaires", "ar": "بيانات حساب بنكي"},
    "national_id": {"en": "a national ID number", "fr": "un numéro d'identité", "ar": "رقم هوية"},
    "secret_key": {"en": "an access key", "fr": "une clé d'accès", "ar": "مفتاح وصول"},
    "business_id": {"en": "a company registration number", "fr": "un numéro d'entreprise", "ar": "رقم تسجيل شركة"},
    "password": {"en": "a password", "fr": "un mot de passe", "ar": "كلمة سر"},
    "classification": {"en": "a confidentiality marking", "fr": "une mention de confidentialité", "ar": "علامة سرية"},
    "custom_rule": {"en": "a phrase your company protects", "fr": "une expression protégée par votre entreprise",
                    "ar": "عبارة تحميها شركتك"},
}

_TEMPLATE = {
    "en": "Amastan stopped this message: it contains {thing}.",
    "fr": "Amastan a arrêté ce message : il contient {thing}.",
    "ar": "أوقف أمستان هذه الرسالة: تحتوي على {thing}.",
}

_APP_BLOCKED = {           # app mode block: the whole tool, not one message
    "en": "Amastan blocks this AI tool on the company network.",
    "fr": "Amastan bloque cet outil d'IA sur le réseau de l'entreprise.",
    "ar": "يحظر أمستان أداة الذكاء الاصطناعي هذه على شبكة الشركة.",
}

_CANNOT_CHECK = {
    "en": "Amastan stopped this message: it could not be checked.",
    "fr": "Amastan a arrêté ce message : il n'a pas pu être vérifié.",
    "ar": "أوقف أمستان هذه الرسالة: تعذّر فحصها.",
}


def message(reason: str, lang: str) -> str:
    if lang not in _TEMPLATE:
        lang = "en"
    if reason == "app_blocked":
        return _APP_BLOCKED[lang]
    thing = _THING.get(reason)
    if thing is None:          # cannot_check, untagged, anything unknown
        return _CANNOT_CHECK[lang]
    return _TEMPLATE[lang].format(thing=thing[lang])
