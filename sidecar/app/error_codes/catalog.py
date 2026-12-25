"""AMS-xxxx operator error catalog (identity, certificates, DLP, RBI, mail, licence, self-test)."""

from __future__ import annotations

import re

from .types import ErrorCodeEntry

_CODE_RE = re.compile(r"^AMS-\d{4}$")

ERROR_CATALOG: dict[str, ErrorCodeEntry] = {
    "AMS-1001": ErrorCodeEntry(
        code="AMS-1001",
        area="identity",
        severity="warning",
        message_en="Directory (LDAP) is unreachable",
        message_fr="L'annuaire (LDAP) est injoignable",
        what_to_check_en="Bind account, password, firewall and DNS to the domain controller.",
        what_to_check_fr="Compte de liaison, mot de passe, pare-feu et DNS vers le contrôleur de domaine.",
        support_detail_en="Redis key swg:ldap:last_test; Keycloak User Federation; sidecar can reach LDAPS/StartTLS per deploy docs.",
        support_detail_fr="Clé Redis swg:ldap:last_test ; fédération Keycloak ; reachability LDAPS/StartTLS.",
        notification_event_id="identity.ldap_unreachable",
    ),
    "AMS-1002": ErrorCodeEntry(
        code="AMS-1002",
        area="identity",
        severity="warning",
        message_en="Directory sync failed",
        message_fr="Échec de la synchronisation annuaire",
        what_to_check_en="Open People & devices › Directory and run a sync; check bind credentials and OU scope.",
        what_to_check_fr="Ouvrir Personnes et appareils › Annuaire et lancer une synchro ; vérifier liaison et périmètre OU.",
        support_detail_en="directory_sync reconciler logs; Mongo users may be stale for group rules.",
        support_detail_fr="Logs du réconciliateur ; utilisateurs Mongo potentiellement obsolètes pour les groupes.",
        notification_event_id="identity.sync_failed",
    ),
    "AMS-1003": ErrorCodeEntry(
        code="AMS-1003",
        area="identity",
        severity="warning",
        message_en="Directory sync held for safety",
        message_fr="Synchronisation annuaire suspendue (sécurité)",
        what_to_check_en="A sync would remove many users—confirm OU and bind account before approving.",
        what_to_check_fr="Une synchro supprimerait beaucoup d'utilisateurs — valider OU et compte de liaison.",
        support_detail_en="identity.sync_held threshold; operator must confirm in Admin UI.",
        support_detail_fr="Seuil identity.sync_held ; confirmation opérateur requise.",
        notification_event_id="identity.sync_held",
    ),
    "AMS-1004": ErrorCodeEntry(
        code="AMS-1004",
        area="identity",
        severity="warning",
        message_en="Directory inventory drifted",
        message_fr="L'inventaire annuaire a dérivé",
        what_to_check_en="Review added/removed users in People & devices › Directory before the next policy compile.",
        what_to_check_fr="Examiner les ajouts/suppressions dans Personnes et appareils › Annuaire avant la prochaine compilation.",
        support_detail_en="identity.directory_drift compares LDAP vs Mongo snapshot.",
        support_detail_fr="identity.directory_drift compare LDAP et l'instantané Mongo.",
        notification_event_id="identity.directory_drift",
    ),
    "AMS-2001": ErrorCodeEntry(
        code="AMS-2001",
        area="certificates",
        severity="warning",
        message_en="TLS leaf certificate expiring soon",
        message_fr="Certificat TLS serveur bientôt expiré",
        what_to_check_en="Plan rotation in System › Certificates or run amastan cert show.",
        what_to_check_fr="Planifier le renouvellement dans Système › Certificats ou amastan cert show.",
        support_detail_en="Prometheus swg_cert_days_to_expiry; warn when auto-renew is overdue (~7d) or at 30% of lifetime for non-auto certs.",
        support_detail_fr="Métrique swg_cert_days_to_expiry ; avertissement si le renouvellement auto est en retard (~7 j) ou à 30 % de la durée pour les certificats non auto.",
        notification_event_id="cert.leaf_expiring",
    ),
    "AMS-2002": ErrorCodeEntry(
        code="AMS-2002",
        area="certificates",
        severity="critical",
        message_en="TLS leaf certificate expiry is critical",
        message_fr="Expiration critique du certificat TLS",
        what_to_check_en="Renew now—browsers and agents may reject HTTPS until rotated.",
        what_to_check_fr="Renouveler immédiatement — les clients peuvent rejeter le HTTPS.",
        support_detail_en="Critical threshold ≤3 days; cert-rotator leaf on disk.",
        support_detail_fr="Seuil critique ≤3 j ; certificat leaf sur disque.",
        notification_event_id="cert.leaf_critical",
    ),
    "AMS-2003": ErrorCodeEntry(
        code="AMS-2003",
        area="certificates",
        severity="warning",
        message_en="Certificate file missing or unreadable",
        message_fr="Fichier certificat manquant ou illisible",
        what_to_check_en="Confirm CA and leaf paths exist and are PEM; check cert-rotator logs.",
        what_to_check_fr="Vérifier chemins CA/leaf en PEM ; consulter les logs cert-rotator.",
        support_detail_en="self-test ST-10; paths from certificates._ca_path / _leaf_path.",
        support_detail_fr="Auto-test ST-10 ; chemins certificates._ca_path / _leaf_path.",
    ),
    "AMS-3001": ErrorCodeEntry(
        code="AMS-3001",
        area="dlp",
        severity="warning",
        emitted=False,
        message_en="DLP worker not ready",
        message_fr="Worker DLP non prêt",
        what_to_check_en="When DLP is on, ensure swg-dlp-worker container is healthy and Redis tap stream is not backlogged.",
        what_to_check_fr="Si DLP est actif, vérifier le conteneur swg-dlp-worker et l'absence de backlog Redis.",
        support_detail_en="External worker GET /ready; DLP_TAP_READY_MAX_XLEN backpressure.",
        support_detail_fr="Worker externe GET /ready ; contre-pression DLP_TAP_READY_MAX_XLEN.",
    ),
    "AMS-3002": ErrorCodeEntry(
        code="AMS-3002",
        area="dlp",
        severity="warning",
        emitted=False,
        message_en="DLP worker unreachable",
        message_fr="Worker DLP injoignable",
        what_to_check_en="Check DLP_WORKER_URL, container health, and network on the data plane.",
        what_to_check_fr="Vérifier DLP_WORKER_URL, santé du conteneur et réseau data plane.",
        support_detail_en="Phase A external worker only when DLP_WORKER_EXTERNAL=1.",
        support_detail_fr="Worker externe Phase A uniquement si DLP_WORKER_EXTERNAL=1.",
    ),
    "AMS-4001": ErrorCodeEntry(
        code="AMS-4001",
        area="rbi",
        severity="warning",
        message_en="Remote browser isolation unavailable",
        message_fr="Navigateur isolé distant indisponible",
        what_to_check_en="Check Goblin hop containers and pool capacity on the data plane (:4443).",
        what_to_check_fr="Vérifier les conteneurs Goblin hop et la capacité sur le data plane (:4443).",
        support_detail_en="GET /admin/rbi/status; notification rbi.unavailable.",
        support_detail_fr="GET /admin/rbi/status ; notification rbi.unavailable.",
        notification_event_id="rbi.unavailable",
    ),
    "AMS-4002": ErrorCodeEntry(
        code="AMS-4002",
        area="rbi",
        severity="warning",
        emitted=False,
        message_en="Remote browser pool is full",
        message_fr="Pool navigateur isolé saturé",
        what_to_check_en="Wait or free idle sessions; review SKU pool limits if this persists.",
        what_to_check_fr="Attendre ou libérer des sessions ; revoir les limites SKU si récurrent.",
        support_detail_en="RBI_OVERFLOW_ACTION=busy_page; rbi_reaper idle reclaim.",
        support_detail_fr="RBI_OVERFLOW_ACTION=busy_page ; reclaim idle rbi_reaper.",
    ),
    "AMS-5001": ErrorCodeEntry(
        code="AMS-5001",
        area="mail",
        severity="warning",
        message_en="Mail engine unreachable from sidecar",
        message_fr="Moteur mail injoignable depuis le sidecar",
        what_to_check_en="Confirm MAIL_ENGINE_URL and that mail-engine container is on the compose network.",
        what_to_check_fr="Confirmer MAIL_ENGINE_URL et que mail-engine est sur le réseau compose.",
        support_detail_en="Known reboot bug when engine runs but sidecar env missing URL (ST-14).",
        support_detail_fr="Bug reboot connu si le moteur tourne sans URL côté sidecar (ST-14).",
    ),
    "AMS-5002": ErrorCodeEntry(
        code="AMS-5002",
        area="mail",
        severity="warning",
        message_en="Alert delivery is not fully configured",
        message_fr="Livraison d'alertes incomplète",
        what_to_check_en="Set up alert email in System › Settings › Email.",
        what_to_check_fr="Configurer l’e-mail des alertes dans Système › Paramètres › E-mail.",
        support_detail_en="Alertmanager /api/v2/status receivers; optional mail engine.",
        support_detail_fr="Récepteurs Alertmanager ; moteur mail optionnel.",
    ),
    "AMS-6001": ErrorCodeEntry(
        code="AMS-6001",
        area="licence",
        severity="critical",
        message_en="Licence expired",
        message_fr="Licence expirée",
        what_to_check_en="Paste a renewed licence in System › Settings › Licence and billing or contact Amastan support.",
        what_to_check_fr="Coller une licence renouvelée dans Système › Paramètres › Licence et facturation ou contacter le support.",
        support_detail_en="Community limits apply; inbox licence.expired.",
        support_detail_fr="Limites Community ; inbox licence.expired.",
    ),
    "AMS-6002": ErrorCodeEntry(
        code="AMS-6002",
        area="licence",
        severity="warning",
        message_en="Licence in grace period",
        message_fr="Licence en période de grâce",
        what_to_check_en="Renew before grace ends or paid features may pause.",
        what_to_check_fr="Renouveler avant la fin du délai de grâce.",
        support_detail_en="resolve_license_context status grace; ST-09 warn.",
        support_detail_fr="resolve_license_context status grace ; ST-09 avertissement.",
    ),
    "AMS-6003": ErrorCodeEntry(
        code="AMS-6003",
        area="licence",
        severity="warning",
        message_en="No commercial licence on this appliance",
        message_fr="Aucune licence commerciale sur cet appliance",
        what_to_check_en="Community limits apply (25 seats); activate a licence when ready.",
        what_to_check_fr="Limites Community (25 sièges) ; activer une licence si besoin.",
        support_detail_en="LicenseStatus.missing; ST-09 warn.",
        support_detail_fr="LicenseStatus.missing ; ST-09 avertissement.",
    ),
    "AMS-6004": ErrorCodeEntry(
        code="AMS-6004",
        area="licence",
        severity="warning",
        message_en="Appliance clock is behind the licence clock",
        message_fr="L'horloge de l'appliance est en retard sur l'horloge de licence",
        what_to_check_en=(
            "Licensed features stay on; licence dates count from the licence clock, which never goes back. "
            "Check time sync (NTP) and who can change the time. If time sync corrected a clock that ran "
            "ahead, a superadmin can reset the licence clock (audited)."
        ),
        what_to_check_fr=(
            "Les fonctions sous licence restent actives ; les dates de licence suivent l'horloge de licence, "
            "qui ne recule jamais. Vérifiez la synchronisation de l'heure (NTP) et qui peut changer l'heure. "
            "Si la synchronisation a corrigé une horloge en avance, un superadmin peut réinitialiser "
            "l'horloge de licence (action auditée)."
        ),
        support_detail_en="licensing.clock_guard rolled_back (wall clock behind licence clock beyond skew); ST-09 warn.",
        support_detail_fr="licensing.clock_guard rolled_back (horloge en retard au-delà de la tolérance) ; ST-09 avertissement.",
    ),
    "AMS-6005": ErrorCodeEntry(
        code="AMS-6005",
        area="licence",
        severity="critical",
        message_en="Licence not valid on this appliance",
        message_fr="Licence non valide sur cet appliance",
        what_to_check_en="Open System › Settings › Licence and billing: wrong appliance, tampered file, or unknown vendor key.",
        what_to_check_fr="Ouvrir Système › Paramètres › Licence et facturation : mauvais appliance, fichier altéré ou clé inconnue.",
        support_detail_en="LicenseStatus.invalid; ST-09 self-test.",
        support_detail_fr="LicenseStatus.invalid ; auto-test ST-09.",
        emitted=True,
    ),
    "AMS-6006": ErrorCodeEntry(
        code="AMS-6006",
        area="licence",
        severity="critical",
        message_en="Licence cannot be verified right now",
        message_fr="Impossible de vérifier la licence pour le moment",
        what_to_check_en=(
            "No copy of the licence clock can be read (licence store, licence folder, database), so licensed "
            "features are off. Check System › Service status. If every copy was wiped, a superadmin can start the "
            "licence clock again: swg-admin license clock-reset (audited, announced)."
        ),
        what_to_check_fr=(
            "Aucune copie de l'horloge de licence n'est lisible (magasin de licence, dossier de licence, base "
            "de données) : les fonctions sous licence sont coupées. Vérifiez Système › État des services. Si toutes les "
            "copies ont été effacées, un superadmin peut redémarrer l'horloge de licence : "
            "swg-admin license clock-reset (action auditée et annoncée)."
        ),
        support_detail_en="LicenseStatus.unverified (W6F LABA-12 round 3, clock_guard copies); ST-09 fail; inbox licence.unverified.",
        support_detail_fr="LicenseStatus.unverified (W6F LABA-12 round 3) ; ST-09 échec ; inbox licence.unverified.",
    ),
    "AMS-7001": ErrorCodeEntry(
        code="AMS-7001",
        area="selftest",
        severity="critical",
        message_en="Appliance self-test failed",
        message_fr="Échec de l'auto-test appliance",
        what_to_check_en="Run amastan selftest and fix failed checks before go-live.",
        what_to_check_fr="Lancer amastan selftest et corriger les échecs.",
        support_detail_en="python -m app.selftest.probe --json merged with host checks.",
        support_detail_fr="python -m app.selftest.probe --json fusionné avec contrôles hôte.",
        notification_event_id="system.selftest_failed",
        emitted=True,
    ),
    "AMS-7002": ErrorCodeEntry(
        code="AMS-7002",
        area="selftest",
        severity="critical",
        message_en="Database or cache unreachable",
        message_fr="Base de données ou cache injoignable",
        what_to_check_en="Check Redis and Mongo containers; amastan status · docker compose restart sidecar-a.",
        what_to_check_fr="Vérifier Redis et Mongo ; amastan status · docker compose restart sidecar-a.",
        support_detail_en="ST-07 stores check.",
        support_detail_fr="Contrôle ST-07 stores.",
    ),
    "AMS-7003": ErrorCodeEntry(
        code="AMS-7003",
        area="selftest",
        severity="critical",
        message_en="Development or lab secrets still enabled",
        message_fr="Secrets labo/développement encore actifs",
        what_to_check_en="Remove development admin password env, example JWT keys, DEV_MODE from production .env.",
        what_to_check_fr="Retirer mot de passe admin de développement, clés JWT d'exemple, DEV_MODE du .env production.",
        support_detail_en="ST-16 check.",
        support_detail_fr="Contrôle ST-16.",
    ),
    "AMS-7004": ErrorCodeEntry(
        code="AMS-7004",
        area="selftest",
        severity="critical",
        message_en="Dataplane (Envoy) is not ready",
        message_fr="Dataplane (Envoy) non prêt",
        what_to_check_en="Check Envoy and the edge policy bundle; see Filtering path on System › Service status.",
        what_to_check_fr="Vérifier Envoy et le bundle de politique ; voir Chemin de filtrage dans Système › État des services.",
        support_detail_en="notification dataplane.envoy_not_ready.",
        support_detail_fr="notification dataplane.envoy_not_ready.",
        notification_event_id="dataplane.envoy_not_ready",
    ),
    "AMS-8001": ErrorCodeEntry(
        code="AMS-8001",
        area="disk_encryption",
        severity="critical",
        message_en="Full-disk encryption is not active",
        message_fr="Chiffrement disque complet inactif",
        what_to_check_en="Run setup storage (press e) or first-boot enrolment on a customer image.",
        what_to_check_fr="Lancer l'étape stockage du setup (touche e) ou l'enrôlement first-boot.",
        support_detail_en="ST-19 host check; state file /var/lib/amastan/disk-encryption.json",
        support_detail_fr="Contrôle ST-19 ; fichier d'état disk-encryption.json",
        emitted=True,
    ),
    "AMS-8002": ErrorCodeEntry(
        code="AMS-8002",
        area="disk_encryption",
        severity="critical",
        message_en="Bootstrap LUKS keyslot still present",
        message_fr="Ancien slot LUKS bootstrap encore présent",
        what_to_check_en="Finish remove-bootstrap enrolment step; verify luksDump has no shared bootstrap slot.",
        what_to_check_fr="Terminer l'étape remove-bootstrap ; vérifier luksDump.",
        support_detail_en="ST-19 after setup.done",
        support_detail_fr="ST-19 après setup.done",
        emitted=True,
    ),
    "AMS-8003": ErrorCodeEntry(
        code="AMS-8003",
        area="disk_encryption",
        severity="critical",
        message_en="LUKS re-encryption did not finish",
        message_fr="Re-chiffrement LUKS non terminé",
        what_to_check_en="Reboot; amastan-luks-reencrypt-resume.service must resume before the stack starts.",
        what_to_check_fr="Redémarrer ; le service resume doit finir avant la stack.",
        support_detail_en="cryptsetup reencrypt --resume-only",
        support_detail_fr="cryptsetup reencrypt --resume-only",
        emitted=True,
    ),
    "AMS-8004": ErrorCodeEntry(
        code="AMS-8004",
        area="disk_encryption",
        severity="warning",
        message_en="TPM present but unlock policy is manual",
        message_fr="TPM présent mais déverrouillage manuel",
        what_to_check_en="Re-run tpm-bind or set operator passphrase during setup.",
        what_to_check_fr="Relancer tpm-bind ou le mot de passe opérateur au setup.",
        support_detail_en="Clevis PCR7 binding",
        support_detail_fr="Liaison Clevis PCR7",
    ),
    "AMS-8005": ErrorCodeEntry(
        code="AMS-8005",
        area="disk_encryption",
        severity="critical",
        message_en="Recovery code hash missing",
        message_fr="Empreinte du code de secours absente",
        what_to_check_en="Complete add-recovery step; /etc/amastan/recovery.codehash must exist (mode 600).",
        what_to_check_fr="Terminer add-recovery ; recovery.codehash requis (mode 600).",
        support_detail_en="argon2id PHC hash only",
        support_detail_fr="Hash argon2id PHC uniquement",
        emitted=True,
    ),
}

_BY_NOTIFICATION: dict[str, str] = {
    e.notification_event_id: e.code
    for e in ERROR_CATALOG.values()
    if e.notification_event_id
}

def get_code_entry(code: str) -> ErrorCodeEntry:
    key = (code or "").strip().upper()
    try:
        return ERROR_CATALOG[key]
    except KeyError as exc:
        raise KeyError(f"unknown AMS error code: {code}") from exc


def code_for_notification(event_id: str) -> str | None:
    return _BY_NOTIFICATION.get((event_id or "").strip())


def all_entries() -> list[ErrorCodeEntry]:
    return list(ERROR_CATALOG.values())
