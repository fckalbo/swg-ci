"""Map ``decided_by`` codes to per-locale reason lines on the block page."""

from __future__ import annotations

DECIDED_BY_VALUES: tuple[str, ...] = (
    "block_list",
    "allow_list",
    "allow_bloom",
    "suffix_allow",
    "override",
    "category",
    "sector_pack",
    "ai",
    "default_allow",
    "default_block",
    "connect_policy",
    "port_refused",
    "degraded",
    "l2_cache",
)

# English defaults; client i18n table mirrors these per locale in ``reason_i18n_json``.
REASON_EN: dict[str, str] = {
    "block_list": "This site is on your organisation's block list.",
    "allow_list": "Policy blocked this request after an allow-list check.",
    "allow_bloom": "Allowed by a probabilistic allow list (may be a false positive).",
    "suffix_allow": "A domain suffix rule blocked this site.",
    "override": "An administrator override requires this site to stay blocked.",
    "category": "This site's category is blocked by policy.",
    "sector_pack": "A sector security pack blocks this site.",
    "ai": "The AI policy engine blocked this site.",
    "default_allow": "Default policy blocked this request.",
    "default_block": "Default policy blocked this site.",
    "connect_policy": "The proxy refused this connection by policy.",
    "port_refused": "This destination port is not allowed through the proxy.",
    "degraded": "The site check is temporarily unavailable. This is not a decision about this site: try again in a few minutes.",
    "l2_cache": "A cached security decision blocked this site.",
}

REASON_I18N: dict[str, dict[str, str]] = {
    "en-US": dict(REASON_EN),
    "fr-FR": {
        "block_list": "Ce site figure sur la liste de blocage de votre organisation.",
        "allow_list": "La politique a bloqué cette demande après une vérification de liste d'autorisation.",
        "allow_bloom": "Autorisé par une liste d'autorisation probabiliste (faux positif possible).",
        "suffix_allow": "Une règle de suffixe de domaine a bloqué ce site.",
        "override": "Une dérogation administrateur impose le blocage de ce site.",
        "category": "La catégorie de ce site est bloquée par la politique.",
        "sector_pack": "Un pack sectoriel bloque ce site.",
        "ai": "Le moteur de politique IA a bloqué ce site.",
        "default_allow": "La politique par défaut a bloqué cette demande.",
        "default_block": "La politique par défaut a bloqué ce site.",
        "connect_policy": "Le proxy a refusé cette connexion selon la politique.",
        "port_refused": "Ce port de destination n'est pas autorisé via le proxy.",
        "degraded": "La vérification des sites est temporairement indisponible. Ce n'est pas une décision sur ce site : réessayez dans quelques minutes.",
        "l2_cache": "Une décision de sécurité en cache a bloqué ce site.",
    },
    "ar-SA": {
        "block_list": "هذا الموقع موجود في قائمة الحظر لدى مؤسستك.",
        "allow_list": "حظرت السياسة هذا الطلب بعد فحص قائمة السماح.",
        "allow_bloom": "مسموح بقائمة سماح احتمالية (قد يكون إيجابياً كاذباً).",
        "suffix_allow": "قاعدة لاحقة للنطاق حظرت هذا الموقع.",
        "override": "تجاوز المسؤول يتطلب إبقاء هذا الموقع محظوراً.",
        "category": "فئة هذا الموقع محظورة بموجب السياسة.",
        "sector_pack": "حزمة قطاع أمنية تحظر هذا الموقع.",
        "ai": "محرك سياسة الذكاء الاصطناعي حظر هذا الموقع.",
        "default_allow": "السياسة الافتراضية حظرت هذا الطلب.",
        "default_block": "السياسة الافتراضية حظرت هذا الموقع.",
        "connect_policy": "رفض الوكيل هذا الاتصال بموجب السياسة.",
        "port_refused": "منفذ الوجهة هذا غير مسموح عبر الوكيل.",
        "degraded": "فحص المواقع غير متاح مؤقتاً. هذا ليس قراراً بشأن هذا الموقع: أعد المحاولة بعد بضع دقائق.",
        "l2_cache": "قرار أمني مخزّن حظر هذا الموقع.",
    },
    "de-DE": {
        "block_list": "Diese Website steht auf der Sperrliste Ihrer Organisation.",
        "allow_list": "Die Richtlinie hat diese Anfrage nach einer Zulassungslistenprüfung blockiert.",
        "allow_bloom": "Durch eine probabilistische Zulassungsliste erlaubt (möglicherweise falsch positiv).",
        "suffix_allow": "Eine Domänensuffixregel hat diese Website blockiert.",
        "override": "Eine Administrator-Ausnahme verlangt, dass diese Website gesperrt bleibt.",
        "category": "Die Kategorie dieser Website ist durch die Richtlinie gesperrt.",
        "sector_pack": "Ein branchenspezifisches Sicherheitspaket sperrt diese Website.",
        "ai": "Die KI-Richtlinien-Engine hat diese Website blockiert.",
        "default_allow": "Die Standardrichtlinie hat diese Anfrage blockiert.",
        "default_block": "Die Standardrichtlinie hat diese Website blockiert.",
        "connect_policy": "Der Proxy hat diese Verbindung gemäß Richtlinie abgelehnt.",
        "port_refused": "Dieser Zielport ist über den Proxy nicht erlaubt.",
        "degraded": "Die Website-Prüfung ist vorübergehend nicht verfügbar. Dies ist keine Entscheidung über diese Website: Versuchen Sie es in einigen Minuten erneut.",  # MACHINE_DRAFT (W6F LABA-06): locale owner to review
        "l2_cache": "Eine zwischengespeicherte Sicherheitsentscheidung hat diese Website blockiert.",
    },
    "es-ES": {
        "block_list": "Este sitio está en la lista de bloqueo de su organización.",
        "allow_list": "La política bloqueó esta solicitud tras una comprobación de lista de permitidos.",
        "allow_bloom": "Permitido por una lista de permitidos probabilística (puede ser un falso positivo).",
        "suffix_allow": "Una regla de sufijo de dominio bloqueó este sitio.",
        "override": "Una excepción de administrador exige que este sitio permanezca bloqueado.",
        "category": "La categoría de este sitio está bloqueada por la política.",
        "sector_pack": "Un paquete de seguridad sectorial bloquea este sitio.",
        "ai": "El motor de política de IA bloqueó este sitio.",
        "default_allow": "La política predeterminada bloqueó esta solicitud.",
        "default_block": "La política predeterminada bloqueó este sitio.",
        "connect_policy": "El proxy rechazó esta conexión según la política.",
        "port_refused": "Este puerto de destino no está permitido a través del proxy.",
        "degraded": "La comprobación de sitios no está disponible temporalmente. No es una decisión sobre este sitio: inténtelo de nuevo en unos minutos.",  # MACHINE_DRAFT (W6F LABA-06): locale owner to review
        "l2_cache": "Una decisión de seguridad en caché bloqueó este sitio.",
    },
    "pt-BR": {
        "block_list": "Este site está na lista de bloqueio da sua organização.",
        "allow_list": "A política bloqueou esta solicitação após uma verificação da lista de permissões.",
        "allow_bloom": "Permitido por uma lista de permissões probabilística (pode ser um falso positivo).",
        "suffix_allow": "Uma regra de sufixo de domínio bloqueou este site.",
        "override": "Uma exceção do administrador exige que este site permaneça bloqueado.",
        "category": "A categoria deste site está bloqueada pela política.",
        "sector_pack": "Um pacote de segurança setorial bloqueia este site.",
        "ai": "O mecanismo de política de IA bloqueou este site.",
        "default_allow": "A política padrão bloqueou esta solicitação.",
        "default_block": "A política padrão bloqueou este site.",
        "connect_policy": "O proxy recusou esta conexão conforme a política.",
        "port_refused": "Esta porta de destino não é permitida pelo proxy.",
        "degraded": "A verificação de sites está temporariamente indisponível. Isto não é uma decisão sobre este site: tente novamente em alguns minutos.",  # MACHINE_DRAFT (W6F LABA-06): locale owner to review
        "l2_cache": "Uma decisão de segurança em cache bloqueou este site.",
    },
    "ja-JP": {
        "block_list": "このサイトは組織のブロックリストに登録されています。",
        "allow_list": "許可リストの確認後、ポリシーによりこのリクエストはブロックされました。",
        "allow_bloom": "確率的な許可リストにより許可（偽陽性の可能性あり）。",
        "suffix_allow": "ドメイン接尾辞ルールによりこのサイトはブロックされました。",
        "override": "管理者の上書きにより、このサイトはブロックされたままです。",
        "category": "このサイトのカテゴリはポリシーによりブロックされています。",
        "sector_pack": "業種向けセキュリティパックがこのサイトをブロックしています。",
        "ai": "AI ポリシーエンジンがこのサイトをブロックしました。",
        "default_allow": "デフォルトポリシーがこのリクエストをブロックしました。",
        "default_block": "デフォルトポリシーがこのサイトをブロックしました。",
        "connect_policy": "ポリシーによりプロキシがこの接続を拒否しました。",
        "port_refused": "この宛先ポートはプロキシ経由で許可されていません。",
        "degraded": "サイトの確認が一時的に利用できません。これはこのサイトに対する判定ではありません。数分後にもう一度お試しください。",  # MACHINE_DRAFT (W6F LABA-06): locale owner to review
        "l2_cache": "キャッシュされたセキュリティ判定がこのサイトをブロックしました。",
    },
    "zh-Hans": {
        "block_list": "此站点在您组织的阻止列表中。",
        "allow_list": "策略在允许列表检查后阻止了此请求。",
        "allow_bloom": "由概率允许列表放行（可能为误报）。",
        "suffix_allow": "域名后缀规则阻止了此站点。",
        "override": "管理员覆盖要求此站点保持阻止。",
        "category": "此站点的类别被策略阻止。",
        "sector_pack": "行业安全包阻止了此站点。",
        "ai": "AI 策略引擎阻止了此站点。",
        "default_allow": "默认策略阻止了此请求。",
        "default_block": "默认策略阻止了此站点。",
        "connect_policy": "代理按策略拒绝了此连接。",
        "port_refused": "不允许通过代理访问此目标端口。",
        "degraded": "网站检查暂时不可用。这不是针对此网站的判定：请几分钟后重试。",  # MACHINE_DRAFT (W6F LABA-06): locale owner to review
        "l2_cache": "缓存的安全判定阻止了此站点。",
    },
}


def infer_decided_by(base: dict) -> str:
    """Best-effort ``decided_by`` from classify payload fields (pre-W2-D)."""
    explicit = str(base.get("decided_by") or "").strip()
    if explicit in DECIDED_BY_VALUES:
        return explicit
    reason = str(base.get("reason") or "").lower()
    hit = str(base.get("hit_type") or base.get("reason") or "").lower()
    if "port" in reason and "allow" in reason:
        return "port_refused"
    if hit in ("blocklist", "blocklisted") or "blocklist" in reason:
        return "block_list"
    if "suffix" in hit or "suffix" in reason:
        return "block_list"
    if "override" in hit or "override" in reason:
        return "override"
    if "categor" in reason:
        return "category"
    if "sector" in reason or "pack" in reason:
        return "sector_pack"
    if "ai" in reason or "ml" in reason:
        return "ai"
    if "connect" in reason or "tunnel" in reason:
        return "connect_policy"
    if base.get("degraded"):
        return "degraded"
    if "l2" in reason or "cache" in reason:
        return "l2_cache"
    return "default_block"


def reason_text(decided_by: str, locale: str = "en-US") -> str:
    table = REASON_I18N.get(locale) or REASON_I18N["en-US"]
    return table.get(decided_by) or REASON_EN.get(decided_by) or REASON_EN["default_block"]
