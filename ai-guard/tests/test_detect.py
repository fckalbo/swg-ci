import random
import time

from ai_guard.detect import Hit, detect
from ai_guard.limits import Limits
from ai_guard.normalise import normalise


def hits(text, level="universal"): return detect(normalise(text, Limits()), level=level)
def of(text, detector):            return [h for h in hits(text) if h.detector == detector]
def one(text, detector):           return next(h for h in hits(text) if h.detector == detector)


def luhn_complete(prefix: str) -> str:
    total = 0
    for i, c in enumerate(reversed(prefix)):
        n = int(c)
        if i % 2 == 0:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
    return prefix + str((10 - total % 10) % 10)


# ---- card
def test_card_with_context_is_near_certain():   assert one("ma carte 4111 1111 1111 1111 exp 12/27", "card").certainty == "near_certain"
def test_bare_card_number_is_only_likely():     assert one("4111111111111111", "card").certainty == "likely"
def test_luhn_number_with_no_brand_is_likely(): assert one("ref 1234567812345670", "card").certainty == "likely"
def test_luhn_failure_is_no_hit():              assert not of("carte 4111 1111 1111 1112", "card")
def test_card_in_arabic_digits_with_context():  assert one("بطاقة ٤١١١ ١١١١ ١١١١ ١١١١", "card").certainty == "near_certain"
def test_amex_grouping():                       assert one("card 3782 822463 10005", "card").certainty == "near_certain"
def test_odd_separators_are_tolerated():        assert one("carte 4 1 1 1-1111.1111 1111", "card").certainty == "near_certain"
def test_card_followed_by_its_expiry():         assert one("4111 1111 1111 1111 12/27", "card").certainty == "near_certain"
def test_grouped_in_fours_is_context_alone():   assert one("x 4111 1111 1111 1111", "card").certainty == "near_certain"
def test_url_encoded_card():                    assert one("carte%204111%201111%201111%201111", "card").certainty == "near_certain"
def test_wrong_brand_length_is_likely():
    v15 = luhn_complete("41111111111111")             # 15 digits starting with 4: not a Visa length
    assert one(f"carte {v15}", "card").certainty == "likely"
def test_expiry_without_brand_is_a_local_card():   # replaces test_expiry_without_brand_is_likely (R49)
    assert one("1234567812345670 exp 12/27", "local_card").certainty == "near_certain"
def test_visa_with_far_context_is_likely():
    assert one("carte " + "x" * 60 + " 4111111111111111", "card").certainty == "likely"
def test_card_glued_to_letters_is_nothing():   assert not of("carte abc4111111111111111", "card")

def test_context_word_is_an_alternative():
    assert one("cvv 4111111111111111", "card").certainty == "near_certain"
    assert one("4111111111111111 (12 / 2027)", "card").certainty == "near_certain"

def test_mask_keeps_first_and_last_four():
    m = one("ma carte 4111 1111 1111 1111 exp 12/27", "card").masked
    assert "4111" in m and "1111 1111 1111" not in m and "11111111" not in m and len(m) <= 120

def test_mask_hides_digits_continuing_the_run():
    m = one("tracking 4111 1111 1111 1111 12 merci", "card").masked
    assert "4111" in m and "12 merci" not in m

def test_mask_hides_neighbouring_digits():
    m = one("5500 0000 0000 0004 carte 4111 1111 1111 1111", "card").masked
    assert "0000 0000" not in m

# ---- iban
def test_dz_and_ma_ibans_are_only_likely():
    for cc, n in (("DZ", 26), ("MA", 28)):
        body = "0" * (n - 4)
        chk = 98 - int(str(int(body)) + "".join(str(ord(c) - 55) for c in cc) + "00") % 97
        iban = f"{cc}{chk:02d}{body}"
        assert one(f"IBAN {iban}", "iban").certainty == "likely", cc

def test_iban_known_country():   assert one("IBAN FR76 3000 6000 0112 3456 7890 189", "iban").certainty == "near_certain"
def test_iban_bad_key():         assert not of("FR76 3000 6000 0112 3456 7890 188", "iban")
def test_iban_compact_and_followed_by_text():
    assert one("iban FR7630006000011234567890189 merci", "iban").certainty == "near_certain"
def test_iban_wrong_length_for_country_is_nothing():
    assert not of("FR76 3000 6000 0112 3456 7890 1890", "iban")      # glued digit: longer token
    assert not of("FR76 3000 6000 0112 3456 7890 18", "iban")        # too short
def test_iban_unlisted_country_is_likely():
    assert one("NO93 8601 1117 947", "iban").certainty == "likely"
def test_iban_mask_hides_middle():
    m = one("IBAN FR76 3000 6000 0112 3456 7890 189", "iban").masked
    assert "FR76****0189" in m and "3000" not in m
def test_iban_after_junk_prefix():
    assert one("AB12 FR76 3000 6000 0112 3456 7890 189", "iban").certainty == "near_certain"

# ---- fr_nir
def _nir(body="1840575123456"): return f"{body}{97 - int(body) % 97:02d}"
def test_fr_nir_with_valid_key():                assert one(f"NIR {_nir()}", "fr_nir").certainty == "near_certain"
def test_fr_nir_bad_key():                       assert not of("NIR 184057512345600", "fr_nir")
def test_fr_nir_bad_first_digit():               assert not of(f"NIR {_nir('3840575123456')}", "fr_nir")
def test_fr_nir_bad_month():                     assert not of(f"NIR {_nir('1841375123456')}", "fr_nir")
def test_fr_nir_mask():
    m = one(f"NIR {_nir()}", "fr_nir").masked
    assert _nir()[:4] in m and _nir()[:10] not in m

# ---- dz_id
def test_dz_id_only_warns():     assert one("NIF 123456789012345", "dz_id").certainty == "likely"
def test_dz_id_18_digits():      assert one("carte nationale 123456789012345678", "dz_id").certainty == "likely"
def test_long_number_alone_is_nothing(): assert not of("order 123456789012345", "dz_id")
def test_dz_id_other_length_is_nothing(): assert not of("NIF 1234567890123456", "dz_id")

# ---- secrets
def test_pem_key():
    h = one("-----BEGIN RSA PRIVATE KEY-----\nMIIEow" + "A" * 200 + "\n-----END RSA PRIVATE KEY-----", "private_key")
    assert h.certainty == "near_certain" and "MIIEow" not in h.masked
def test_pem_header_alone_is_nothing():  assert not of("the line -----BEGIN PRIVATE KEY----- starts a key", "private_key")
def test_openssh_key():
    assert one("-----BEGIN OPENSSH PRIVATE KEY-----\n" + "b3BlbnNzaC1rZXk" * 6, "private_key").certainty == "near_certain"
def test_github_token():
    h = one("token ghp_" + "a" * 36, "cloud_key")
    assert h.certainty == "near_certain" and "aaaa" not in h.masked
def test_github_token_too_short():       assert not of("token ghp_" + "a" * 20, "cloud_key")
def test_other_cloud_formats():
    for t in ("glpat-" + "a" * 20, "xoxb-" + "1" * 12, "AIza" + "b" * 35, "AccountKey=" + "A" * 86):
        assert one(t, "cloud_key").certainty == "near_certain", t
def test_aws_id_alone_is_likely(): assert one("AKIAIOSFODNN7EXAMPLE", "cloud_key").certainty == "likely"
def test_aws_id_with_secret_is_near_certain():
    assert one("AKIAIOSFODNN7EXAMPLE secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "cloud_key").certainty == "near_certain"
def test_aws_id_with_git_hash_is_likely():
    assert one("AKIAIOSFODNN7EXAMPLE commit " + "a1" * 20, "cloud_key").certainty == "likely"
def test_connection_string():
    h = one("postgres://app:S3cretPass99@db.internal/prod", "password")
    assert h.certainty == "near_certain" and "S3cretPass99" not in h.masked
def test_connection_string_without_credentials(): assert not of("postgres://db.internal/prod", "password")
def test_password_assignment():
    h = one("config: password = Tr0ub4dor&3x", "password")
    assert h.certainty == "near_certain" and "Tr0ub4dor" not in h.masked
def test_password_french_and_arabic():
    assert one("mot de passe: Abcdef123456", "password").certainty == "near_certain"
    assert one("كلمة السر: Abcdef123456", "password").certainty == "near_certain"
def test_password_json_form():  assert one('{"password": "Abcdef123456"}', "password").certainty == "near_certain"
def test_short_password_is_nothing():    assert not of("password=abc123", "password")
def test_placeholder_password_is_nothing():
    for v in ("********", "<your-password>", "${DB_PASS}", "xxxxxxxxx", "XXXsecret1", "changeme", "Password"):
        assert not of(f"password={v}", "password"), v
    assert not of("password=********", "password")

# ---- classification
def test_classification_word():  assert one("Document confidentiel", "classification").certainty == "likely"
def test_classification_arabic_and_phrases():
    for t in ("وثيقة سري للغاية", "Internal only", "diffusion restreinte", "secret défense"):
        assert one(t, "classification").certainty == "likely", t
def test_classification_inside_other_word_is_nothing(): assert not of("une réunion confidentiellement", "classification") and not of("سريع", "classification")

# ---- level and de-duplication
def test_raw_level_drops_likely(): assert hits("Document confidentiel 4111111111111111", level="raw") == []
def test_raw_level_keeps_near_certain(): assert len(hits("carte 4111111111111111", level="raw")) == 1
def test_same_value_twice_is_one_hit():
    assert len(of("carte 4111111111111111 et encore 4111 1111 1111 1111 carte", "card")) == 1
def test_decoded_text_is_scanned():
    import base64
    b = base64.b64encode(b"ma carte 4111 1111 1111 1111 exp 12/27").decode()
    assert one("data " + b, "card").certainty == "near_certain"
def test_value_id_never_in_repr():
    h = one("carte 4111111111111111", "card")
    assert h.value_id not in repr(h) and "value_id" not in repr(h) and isinstance(h, Hit)

# ---- precision / latency
def test_random_luhn_numbers_without_context_never_block():
    rng = random.Random(1234)
    for _ in range(10_000):
        n = luhn_complete("".join(rng.choice("0123456789") for _ in range(15)))
        assert not [h for h in hits(n) if h.detector == "card" and h.certainty == "near_certain"], n

def test_detect_latency_on_32kb_prompt():
    rng = random.Random(7)
    words = ["bonjour", "the", "invoice", "2024-05-17", "ref", "12345", "dossier", "client", "merci", "total", "98.50", "EUR"]
    text = ""
    while len(text) < 32 * 1024:
        text += " ".join(rng.choice(words) for _ in range(12)) + "\n"
    text += "carte 4111 1111 1111 1111 exp 12/27"
    norm = normalise(text, Limits())
    detect(norm, level="universal")
    t0 = time.perf_counter()
    for _ in range(20):
        detect(norm, level="universal")
    avg_ms = (time.perf_counter() - t0) / 20 * 1000
    print(f"detect avg {avg_ms:.2f} ms")
    assert avg_ms < 50


# ================================================================ fix round 1
import pytest

from ai_guard.limits import CannotCheck


def near(text, detector=None):
    return [h for h in hits(text) if h.certainty == "near_certain" and (detector is None or h.detector == detector)]


# ---- passwords: code, env dumps and prose must not block
@pytest.mark.parametrize("line", [
    'password = request.form["password"]',
    'DB_PASSWORD=os.environ["DB_PASSWORD"]',
    "pwd = getpass()",
    'password = config.get("db", "password")',
    "password = settings.DB_PASSWORD",
    "self.password = password_hash(raw)",
    "password=$DB_PASS",
    'password: "{{vault_db_password}}"',
    "if password==stored_hash:",
    "PWD=/home/runner/work/project",
    "pwd: /var/www/html",
    "Password: incorrect",
    "mdp: oublié?? réinitialiser",
    "postgres://postgres:postgres@localhost:5432/app",
    '{"user":"app","password":"${DB_PASS}","host":"db"}',
    '{"password": "changeme", "x": 1}',
    '{"password": "********", "x": 1}',
    "password=%(db_password)s",
    "password: ./secrets/db.txt",
    "password = ENV_DB_PASSWORD",
])
def test_code_and_prose_do_not_block(line):
    assert not near(line), line


def test_code_like_password_is_still_recorded():
    assert one("password = settings.DB_PASSWORD", "password").certainty == "likely"
    assert one("postgres://postgres:postgres@localhost:5432/app", "password").certainty == "likely"


def test_quoted_literal_still_blocks():
    assert one('password="test1234"', "password").certainty == "near_certain"
    assert one("pwd='Hunter2!xy'", "password").certainty == "near_certain"
    assert one('{"user":"app","password":"Abcdef123456","host":"db"}', "password").certainty == "near_certain"


# ---- card / NIR precision loops
def test_four_digit_tables_never_block():
    rng = random.Random(11)
    for _ in range(2000):
        t = " ".join(str(rng.randint(1000, 9999)) for _ in range(rng.choice((5, 6, 7))))
        assert not near(t, "card"), t


def test_ids_next_to_iso_dates_never_block():
    rng = random.Random(12)
    for _ in range(2000):
        d = f"{rng.randint(2015, 2026)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
        n = rng.randint(10 ** 15, 10 ** 16 - 1) if rng.random() < .5 else rng.randint(10 ** 12, 10 ** 13 - 1)
        for t in (f"created {d} id {n}", f"id {n} created_at {d}", f"{d} {n}"):
            assert not near(t, "card"), t


def test_ids_next_to_phone_numbers_never_block():
    rng = random.Random(13)
    for _ in range(1000):
        n = rng.randint(10 ** 15, 10 ** 16 - 1)
        assert not near(f"ref {n} tel 06-12-34-56-78", "card")


def test_long_numbers_near_card_words_never_block():
    rng = random.Random(14)
    for _ in range(1000):
        n = rng.randint(10 ** 19, 10 ** 20 - 1)
        assert not near(f"gift card tracking {n}", "card")
        assert not near(f"/cards/{rng.randint(10 ** 15, 10 ** 16 - 1)}", "card")
    assert not near("I will discard 4111111111111111")


def _fr_iban(rng, bank):
    bban = bank + "".join(rng.choice("0123456789") for _ in range(5)) + "".join(rng.choice("0123456789ABCDEFGHJKLMNP") for _ in range(11)) + "%02d" % rng.randint(0, 96)
    num = "".join(str(int(c, 36)) for c in bban + "FR00")
    return f"FR{98 - int(num) % 97:02d}{bban}"


def test_fr_ibans_never_produce_card_hits():
    rng = random.Random(15)
    for _ in range(1500):
        iban = _fr_iban(rng, rng.choice(("30002", "30003", "30004", "30006")))
        grouped = " ".join(iban[i:i + 4] for i in range(0, len(iban), 4))
        for form in (iban, grouped):
            hs = hits(f"mon iban {form} merci")
            assert [h.certainty for h in hs if h.detector == "iban"] == ["near_certain"], form
            assert not [h for h in hs if h.detector in ("card", "fr_nir", "fr_rib")], form


def test_epoch_microsecond_timestamps_are_not_national_ids():
    rng = random.Random(16)
    for _ in range(3000):
        ts = rng.randint(1_700_000_000_000_000, 1_799_999_999_999_999)
        assert not near(f"ts {ts} ok", "fr_nir"), ts
        assert not near(f"ts {ts}", "dz_id")


def test_card_context_word_must_start_a_word():
    assert one("carte 4111111111111111", "card").certainty == "near_certain"
    assert one("discard 4111111111111111", "card").certainty == "likely"


# ---- AWS pair in KEY=value form
AWS_ID, AWS_SECRET = "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def test_aws_pair_in_key_value_form():
    t = f"aws_access_key_id={AWS_ID}\naws_secret_access_key={AWS_SECRET}"
    assert one(t, "cloud_key").certainty == "near_certain"
    t = f"export AWS_ACCESS_KEY_ID={AWS_ID}\nexport AWS_SECRET_ACCESS_KEY={AWS_SECRET}"
    assert one(t, "cloud_key").certainty == "near_certain"
    assert one(f'"AccessKeyId": "{AWS_ID}", "SecretAccessKey": "{AWS_SECRET}"', "cloud_key").certainty == "near_certain"


# ---- caps never silently allow
CARD = "carte 4111 1111 1111 1111 exp 12/27"


def _found_or_cannot(text):
    try:
        hs = hits(text)
    except CannotCheck:
        return True
    return any(h.detector == "card" and h.certainty == "near_certain" for h in hs)


@pytest.mark.parametrize("pad", [
    "1 " * 2001,
    "ts 1764200000123 ok\n" * 201,
    "41.111.11.111 10.0.0.1\n" * 200,
    "1 " * 9000,
])
def test_padding_before_a_card_is_never_a_silent_allow(pad):
    t0 = time.perf_counter()
    assert _found_or_cannot(pad + "\n" + CARD)
    print(f"padding case {len(pad)} chars: {(time.perf_counter() - t0) * 1000:.1f} ms")


def test_padding_before_iban_and_password():
    iban = "IBAN FR76 3000 6000 0112 3456 7890 189"
    pad = "int64 sha256 " * 100
    assert one(pad + iban, "iban").certainty == "near_certain"
    pad = "password=********\n" * 200
    assert one(pad + "password=Abcdef123456", "password").certainty == "near_certain"


def test_over_cap_raises_not_partial(monkeypatch):
    import ai_guard.detect as detect_module
    monkeypatch.setattr(detect_module, "_MAX_STARTS", 20_000)    # the real cap (200,000) behind the deadline
    with pytest.raises(CannotCheck) as e:
        hits("1 " * 25_000 + CARD)
    assert e.value.reason == "over_cap"


def test_deadline_in_the_past_raises():
    with pytest.raises(CannotCheck) as e:
        detect(normalise(CARD, Limits()), level="universal", deadline=time.monotonic() - 1)
    assert e.value.reason == "time_budget"


def test_deadline_in_the_future_is_fine():
    assert detect(normalise(CARD, Limits()), level="universal", deadline=time.monotonic() + 5)


def test_likely_hits_are_capped_but_counted():
    text = " ".join(luhn_complete(f"4{n:014d}") for n in range(100))
    stats = {}
    hs = detect(normalise(text, Limits()), level="universal", stats=stats)
    assert len([h for h in hs if h.detector == "card"]) <= 20 and stats["likely_not_materialised"] > 0


# ---- masking never shows another secret
def _masks(text): return " | ".join(h.masked for h in hits(text))


def test_second_env_hit_does_not_show_first_password():
    m = _masks("DB_PASSWORD=Hunter2!xyZ\nADMIN_PASSWORD=Other9!abcd")
    assert "Hunter2" not in m and "Other9" not in m


def test_two_passwords_on_one_line():
    m = _masks("pwd=Hunter2!xy mdp=Abcdef123456")
    assert "Hunter2" not in m and "Abcdef1234" not in m


def test_token_hit_does_not_show_neighbouring_password():
    for h in hits("password=Hunter2!xy ghp_" + "a" * 36):
        assert "Hunter2" not in h.masked and "aaaa" not in h.masked


def test_passphrase_tail_does_not_leak():
    for h in hits('password: "battery staple horse" end'):
        assert "battery" not in h.masked and "staple" not in h.masked and "horse" not in h.masked


def test_connection_password_with_at_sign():
    m = _masks("postgres://app:ssW0rd!@x@db.internal/prod")
    assert "ssW0rd" not in m and "x@db" not in m


def test_akia_hit_does_not_show_the_secret():
    for h in hits(f"{AWS_ID} then {AWS_SECRET}"):
        assert "wJalr" not in h.masked and "EXAMPLEKEY" not in h.masked


def test_card_hit_does_not_show_a_neighbouring_secret():
    for h in hits("password=Hunter2!xy carte 4111111111111111"):
        assert "Hunter2" not in h.masked


# ================================================================ fix round 2
@pytest.mark.parametrize("line", [
    '{"password": "Password is required"}',
    '{"password": "This field may not be blank."}',
    'password: "Mot de passe incorrect"',
    'label: { password: "Mot de passe", x: 1 }',
    'DB_PASSWORD="$(cat /run/secrets/db_password)"',
    """q = "SELECT * FROM t WHERE x AND password = '" . $_POST['password'] . "'" """,
    """q = "SELECT * FROM t WHERE password = '" + pw + "'" """,
    "Password: Required",
    "Password: Incorrect",
    "password: Optional. The user password",
    'url = f"postgresql://{user}:{password}@{host}:5432/{db}"',
    "postgres://postgres:mysecretpassword@localhost:5432/postgres",
    "mysql://root:x@localhost/db",
    'password: "your_password_here"',
    'password: "example_pass123"',
    "postgres://app:S3cretPass99@localhost/prod",
    "postgres://app:S3cretPass99@db/prod",
    "postgres://app:S3cretPass99@db.example.com/prod",
    "postgres://app:S3cretPass99@127.0.0.1/prod",
])
def test_round2_prose_and_samples_do_not_block(line):
    assert not near(line), line


def test_round2_literals_still_block():
    assert one('password="test1234"', "password").certainty == "near_certain"
    assert one("postgres://app:S3cretPass99@db.internal/prod", "password").certainty == "near_certain"
    assert one("password: Hunter2!xyz", "password").certainty == "near_certain"
    assert one('password: "Abcdef123456"', "password").certainty == "near_certain"


def test_round2_not_literal_is_still_recorded():
    assert one("Password: Incorrect", "password").certainty == "likely"
    assert one("postgres://postgres:mysecretpassword@localhost:5432/postgres", "password").certainty == "likely"


# ---- fr_nir shape
def _nir_spaced(body="1840575123456"):
    k = f"{97 - int(body) % 97:02d}"
    return f"{body[0]} {body[1:3]} {body[3:5]} {body[5:7]} {body[7:10]} {body[10:13]} {k}"


def test_nir_shapes():
    assert one(f"x {_nir_spaced()}", "fr_nir").certainty == "near_certain"
    assert one(f"x {_nir()}", "fr_nir").certainty == "near_certain"
    n = _nir()
    assert one(f"x {n[:13]} {n[13:]}", "fr_nir").certainty == "likely"      # 13+2 needs a NIR word
    assert one(f"NIR {n[:13]} {n[13:]}", "fr_nir").certainty == "near_certain"
    # odd grouping: likely alone, near_certain with a NIR word
    odd = f"{n[:5]} {n[5:10]} {n[10:]}"
    assert one(f"x {odd}", "fr_nir").certainty == "likely"
    assert one(f"sécurité sociale {odd}", "fr_nir").certainty == "near_certain"
    assert one(f"{odd} carte vitale", "fr_nir").certainty == "near_certain"
    # mixed separators in the 1-2-2-2-3-3-2 layout
    mixed = _nir_spaced().replace(" ", "-", 1)
    assert one(f"x {mixed}", "fr_nir").certainty == "likely"


def _no_nir(lines):
    for t in lines:
        assert not near(t, "fr_nir"), t


def test_ip_lists_are_not_nirs():
    rng = random.Random(21)
    ip = lambda: ".".join(str(rng.randint(0, 255)) for _ in range(4))
    _no_nir(f"{ip()} {ip()} {ip()}" for _ in range(4000))


def test_phone_lists_are_not_nirs():
    rng = random.Random(22)
    def ph():
        k = rng.choice(("fr", "+33", "+213"))
        d = [rng.randint(10, 99) for _ in range(4)]
        if k == "fr":
            return f"0{rng.randint(1, 7)} {d[0]} {d[1]} {d[2]} {d[3]}"
        return f"{k} {rng.randint(1, 7)} {d[0]} {d[1]} {d[2]} {d[3]}"
    _no_nir(f"{ph()} {ph()}" for _ in range(4000))


def test_amount_rows_are_not_nirs():
    rng = random.Random(23)
    amt = lambda: f"{rng.randint(1, 9)} {rng.randint(100, 999)}.{rng.randint(10, 99)}"
    _no_nir(" ".join(amt() for _ in range(5)) for _ in range(4000))


def test_small_integer_rows_are_not_nirs():
    rng = random.Random(24)
    _no_nir(" ".join(str(rng.randint(1, 99)) for _ in range(12)) for _ in range(4000))


# ================================================================ fix round 3
@pytest.mark.parametrize("text", [
    '- "POSTGRES_PASSWORD=Xk9#mQ2!vR7p"',
    'docker run -e "DB_PASSWORD=Xk9#mQ2!vR7p" img',
    'psycopg2.connect("host=db.internal user=app password=Xk9#mQ2!vR7p")',
    '"Server=x;Password=Xk9#mQ2!vR7p"',
    "https://h.test/login?password=Gh7kL2mN9pQ4&next=https://example.com/x",
])
def test_password_inside_an_enclosing_string_blocks(text):
    assert one(text, "password").certainty == "near_certain", text
    assert "Xk9#" not in _masks(text) and "Gh7kL" not in _masks(text)


def test_epoch_ms_plus_two_digits_is_not_a_nir():
    rng = random.Random(31)
    _no_nir(f"{rng.randint(1_600_000_000_000, 1_799_999_999_999)} {rng.randint(10, 99)}" for _ in range(6000))


# ================================================================ Task 14 e2e: separator runs (spec 8.1)
# "separators inside digit runs collapsed (spaces, dots, dashes), so `4 9 7 0 - 1 2 ...` is still a
# card number": a run of up to three separator characters between two digits keeps the number whole.
_AR = str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩")


def test_extra_spaces_between_card_groups_still_block():
    assert one("ma carte 4111  1111   1111  1111 exp 12/27", "card").certainty == "near_certain"


def test_spaced_dash_from_the_spec_still_blocks():
    assert one("carte 4 1 1 1 - 1 1 1 1 - 1 1 1 1 - 1 1 1 1", "card").certainty == "near_certain"
    assert one("carte 4111 - 1111 - 1111 - 1111", "card").certainty == "near_certain"
    # R33: wide or mixed separators reach near_certain only through a card word or an expiry
    assert one("x 4111 - 1111 - 1111 - 1111", "card").certainty == "likely"
    assert one("x 4111  1111  1111  1111", "card").certainty == "likely"
    assert one("x 4111 1111-1111.1111", "card").certainty == "likely"


def test_arabic_digits_with_extra_spaces_still_block():
    text = "ma  carte  " + "4111  1111   1111  1111".translate(_AR) + "  exp " + "12/27".translate(_AR)
    assert one(text, "card").certainty == "near_certain"


def test_extra_spaces_keep_every_digit_masked():
    m = one("ma carte 4111  1111   1111  1111 exp 12/27", "card").masked
    assert "4111" in m and m.count("1111") == 1, m
    m = one("tracking 4111  1111  1111  1111  12 merci", "card").masked
    assert "12 merci" not in m, m


def test_longer_separator_runs_end_the_number():
    assert not of("carte 4111    1111    1111    1111", "card")


def test_space_aligned_four_digit_tables_never_block():
    rng = random.Random(41)
    for _ in range(2000):
        sep = rng.choice(("  ", "   ", " - ", " . "))
        t = sep.join(str(rng.randint(1000, 9999)) for _ in range(rng.choice((5, 6, 7))))
        assert not near(t, "card"), t



# ================================================================ Task 14 fix round 1: R33
# A card is near_certain only with Luhn + brand AND (a) whole groups split by ONE identical single
# character, no neighbouring 4-digit group, no 4x4-digit row on the nearest non-empty line above or
# below; or (b) a card word / expiry within 40 chars when the window is the whole digit run.
def _r4(rng):
    return str(rng.randint(1000, 9999))


def _never_near(texts):
    for t in texts:
        assert not near(t, "card"), t


@pytest.mark.parametrize("sep", ["  ", "   ", " - "])
def test_one_row_of_four_columns_with_wide_gaps_never_blocks(sep):
    rng = random.Random(100 + len(sep))
    _never_near(rng.choice(("Revenue", "Total", "Q", "x")) + sep + sep.join(_r4(rng) for _ in range(4))
                for _ in range(3000))


@pytest.mark.parametrize("sep", [" ", "  ", "   "])
def test_rows_of_four_columns_never_block(sep):
    rng = random.Random(110 + len(sep))
    def table():
        rows = [f"row {i}{sep}" + sep.join(_r4(rng) for _ in range(4)) for i in range(rng.choice((2, 3, 5)))]
        return rng.choice(("\n", "\n\n", "\r\n")).join(rows)
    _never_near(table() for _ in range(3000))


def test_aligned_quarter_tables_never_block():
    rng = random.Random(120)
    bad = 0
    for _ in range(500):
        sep = rng.choice((" ", "  ", "   "))
        rows = ["Region" + sep + sep.join(("Q1  ", "Q2  ", "Q3  ", "Q4  "))]
        rows += [f"{rng.choice(('North', 'South', 'East', 'West'))}-{i:02d}{sep}" + sep.join(_r4(rng) for _ in range(4))
                 for i in range(20)]
        bad += bool(near("\n".join(rows), "card"))
    assert bad == 0, f"{bad}/500 tables have a near_certain card"


@pytest.mark.parametrize("cols", ["  ", "   "])
def test_year_column_then_wide_gap_never_blocks(cols):
    rng = random.Random(130 + len(cols))
    _never_near(f"{rng.randint(1990, 2026)}{' ' * rng.randint(4, 6)}" + cols.join(_r4(rng) for _ in range(4))
                for _ in range(3000))


def test_year_column_tables_never_block():
    rng = random.Random(135)
    _never_near("\n".join(f"{2000 + i}     " + " ".join(_r4(rng) for _ in range(4)) for i in range(rng.randint(2, 6)))
                for _ in range(3000))


def _phone(rng):
    return f"0{rng.randint(1, 7)} " + " ".join(f"{rng.randint(0, 99):02d}" for _ in range(4))


def _ip(rng):
    return ".".join(str(rng.randint(0, 255)) for _ in range(4))


def _amount(rng):
    return f"{rng.randint(1, 9)} {rng.randint(100, 999)}.{rng.randint(10, 99)}"


def _iso(rng):
    return f"{rng.randint(2015, 2026)}-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"


@pytest.mark.parametrize("join", [" ", "   ", " - "])
@pytest.mark.parametrize("label,item", [("carte SIM:", _phone), ("carte réseau eth0:", _ip),
                                        ("paiements carte:", _amount), ("card renewals:", _iso)])
def test_lists_next_to_card_words_never_block(label, item, join):
    rng = random.Random(f"{label}|{join}")          # str seeds are deterministic (not hash())
    _never_near(f"{label} " + join.join(item(rng) for _ in range(rng.choice((2, 3, 4)))) for _ in range(3000))


def test_large_aligned_table_is_decided_quickly_and_never_blocks():
    rng = random.Random(140)
    rows, size = [], 0
    while size < 156 * 1024:
        row = f"R{len(rows):05d}   " + "   ".join(_r4(rng) for _ in range(4)) + "   " + " ".join(_r4(rng) for _ in range(4))
        rows.append(row)
        size += len(row) + 1
    norm = normalise("\n".join(rows), Limits())
    best = None
    for _ in range(3):
        t0 = time.perf_counter()
        found = detect(norm, level="universal", deadline=time.monotonic() + 0.8)     # never CannotCheck
        best = min(best or 1e9, (time.perf_counter() - t0) * 1000)
    print(f"156 KB aligned table: detect {best:.0f} ms, {len(found)} hits")
    assert not [h for h in found if h.certainty == "near_certain" and h.detector == "card"]
    assert best < 300, best


_SPEC_VISA = luhn_complete("497012345678901")        # the spec's "4 9 7 0 - 1 2 ..." as a valid Visa


@pytest.mark.parametrize("text", [
    "4111 1111 1111 1111",
    "carte 4111111111111111",
    "4111-1111-1111-1111",
    "4111111111111111 exp 12/27",
    "3782 822463 10005",
    "carte " + " - ".join(" ".join(_SPEC_VISA[i:i + 4]) for i in range(0, 16, 4)),
    "ma  carte  " + "4111  1111   1111  1111".translate(_AR) + "  exp " + "12/27".translate(_AR),
    "بطاقة " + "4111  1111   1111  1111".translate(_AR),
])
def test_card_recall_under_r33(text):
    assert one(text, "card").certainty == "near_certain", text


def _random_nir_body(rng):
    return (f"{rng.choice('12')}{rng.randint(0, 99):02d}{rng.randint(1, 12):02d}{rng.randint(1, 95):02d}"
            f"{rng.randint(1, 999):03d}{rng.randint(1, 999):03d}")


@pytest.mark.parametrize("sep", ["  ", "   ", " - ", " . "])
def test_spaced_nir_layout_needs_one_separator(sep):
    """1-2-2-2-3-3-2 is near_certain alone only with one single-character separator (never wide ones)."""
    rng = random.Random(150 + len(sep))
    for _ in range(3000):
        body = _random_nir_body(rng)
        single = _nir_spaced(body)
        assert [h.certainty for h in of(f"x {single}", "fr_nir")] == ["near_certain"], single   # the shape is real
        wide = single.replace(" ", sep)
        assert not near(f"x {wide}", "fr_nir"), wide


# ---- F6 (b): password recall — a keyword ending an UPPER identifier, a camelCase suffix, an empty URL user
@pytest.mark.parametrize("text", [
    "export PGPASSWORD=Xk9#mQ2vLp7w",
    "PGPASSWORD=Xk9#mQ2vLp7w psql -h db.internal",
    "export MYSQL_PWD=Xk9#mQ2vLp7w",
    "DBPASSWORD: Xk9#mQ2vLp7w",
    "SMTP2PASSWORD=Xk9#mQ2vLp7w",
    '{"dbPassword": "Xk9#mQ2vLp7w"}',
    '{"newPassword":"Xk9#mQ2vLp7w"}',
    "adminPwd: Xk9#mQ2vLp7w",
    "db2Passwd=Xk9#mQ2vLp7w",
    "redis://:Xk9mQ2vLp7wZ@cache.internal:6379/0",
    "mongodb://:Xk9mQ2vLp7wZ@mongo.internal/app",
])
def test_password_recall_identifier_forms(text):
    assert one(text, "password").certainty == "near_certain", text


@pytest.mark.parametrize("text", [
    "const hashPassword = bcrypt.hash(raw)",
    "userPassword: this.form.value",
    "OLDPWD=/home/user/src",
    "PGPASSWORD=$PGPASS psql",
    '{"dbPassword": "${DB_PASS}"}',
    '{"newPassword": "********"}',
    "isPassword=true",
    "superpassword=Xk9#mQ2vLp7w",            # lower-case run-on word: not an identifier ending in the keyword
    "Compassword=Xk9#mQ2vLp7w",
    "redis://:changeme@cache.internal:6379/0",
    "redis://:Xk9mQ2vLp7wZ@localhost:6379/0",
])
def test_identifier_forms_keep_the_no_block_rules(text):
    assert not near(text, "password"), text


# ---- F6 (c): card words — Arabic prefixes and possessive forms, plurals, cardholder
@pytest.mark.parametrize("text", [
    "رقم البطاقة 4111111111111111",
    "بطاقتي 4111111111111111",
    "بطاقته 4111111111111111",
    "وبطاقتي 4111111111111111",
    "دفعت بالبطاقة 4111111111111111",
    "والبطاقة 4111111111111111",
    "وبطاقة 4111111111111111",
    "ببطاقة 4111111111111111",
    "mes cartes: 4111111111111111",
    "test cards 4111111111111111",
    "Cards: 4111111111111111",
    "cardholder 4111111111111111",
    "Cardholder name Jo, 4111111111111111",
])
def test_more_card_words(text):
    assert one(text, "card").certainty == "near_certain", text


@pytest.mark.parametrize("text", [
    "discards 4111111111111111",           # a Latin card word must still start a word
    "cartesian 4111111111111111",          # ... and end one
    "cardsharp 4111111111111111",
    "postcards 4111111111111111",
    "كبطاقة 4111111111111111",             # a prefix that is not one of ال / و / ب / بال / وال
])
def test_card_words_keep_the_word_rules(text):
    assert one(text, "card").certainty == "likely", text


def test_plural_card_words_are_not_url_path_segments():
    assert one("/api/v1/cards/4111111111111111", "card").certainty == "likely"
    assert one("GET /cartes/4111111111111111", "card").certainty == "likely"
    assert one("my cards/4111111111111111", "card").certainty == "near_certain"    # prose before the slash


def test_a_grouped_card_under_an_iban_line_still_blocks():          # an IBAN line is not a table row (R33 (a))
    h = one("IBAN FR76 3000 6000 0112 3456 7890 189\n4111 1111 1111 1111", "card")
    assert h.certainty == "near_certain" and h.via == "grouped"


def test_a_four_by_four_row_that_is_not_an_account_is_still_a_table():
    assert one("1234 5678 9012 3456\n4111 1111 1111 1111", "card").certainty == "likely"


# ---- fix round 1 (claimed spans)
def test_an_iban_ending_the_match_does_not_hide_a_following_row():
    t = "AT61 1904 3002 3457 3201 1234 5678 9012 3456\n4111 1111 1111 1111"
    assert one(t, "card").certainty == "likely"              # a 4x4 outside the account: still a table row
    h = one("IBAN AT61 1904 3002 3457 3201\n4111 1111 1111 1111", "card")
    assert h.certainty == "near_certain" and h.via == "grouped"


def test_thousands_of_iban_lines_are_not_cannot_check():
    t = "\n".join("i;AT61 1904 3002 3457 3201" for _ in range(3200))
    found = detect(normalise(t, Limits()), level="universal", deadline=time.monotonic() + 10)
    assert [h.detector for h in found] == ["iban"]          # no CannotCheck, one aggregated hit


def test_a_made_up_iban_country_does_not_hide_a_card():
    for t in ("ma carte ZZ21 4111 1111 1111 1111 exp 12/27", "ma carte zz21 4111 1111 1111 1111 exp 12/27"):
        assert one(t, "card").certainty == "near_certain"


def test_a_real_registry_iban_outside_the_block_table_is_claimed():
    t = "IBAN AT61 1904 3002 3457 3201\n1234 5678 9012 3456"          # AT is not in _IBAN_LEN
    assert not of(t, "card")


def test_a_registry_country_at_the_wrong_length_is_not_claimed():
    t = "ma carte AT59 4111 1111 1111 1111 X exp 12/27"
    assert one(t, "card").certainty == "near_certain"


# ---- final fix wave I1: a digit of any script is masked in the context, as 0-9 are (§12.1)
def _all_decimal_digits():
    """Every character Python or RE2 calls a decimal digit (Nd); RE2's tables may be newer than Python's."""
    import sys
    import unicodedata

    import re2
    chars = "".join(chr(c) for c in range(sys.maxunicode + 1) if not 0xD800 <= c <= 0xDFFF)
    return sorted({c for c in chars if unicodedata.category(c) == "Nd"} | set(re2.compile(r"\p{Nd}").findall(chars)))


def test_every_unicode_decimal_digit_is_starred_in_the_context():
    from ai_guard.detect import _gap, _stars
    digits = _all_decimal_digits()
    assert len(digits) >= 660
    for d in digits:
        assert _gap(f"compte {d * 6} ici", False, "") == "compte ****** ici", hex(ord(d))
        assert _gap(f"{d}{d} ici", False, "right") == "** ici", hex(ord(d))        # the rest of a number cut by the window
        assert _gap(f"ici {d}{d}", False, "left") == "ici **", hex(ord(d))
        assert _stars(next(iter(__import__("re2").compile(r".+").finditer(d * 3)))) == "***", hex(ord(d))


def test_a_card_in_arabic_indic_digits_never_shows_in_the_mask_of_the_hit_beside_it():
    rng = random.Random(1101)
    for _ in range(2000):
        a, b = luhn_complete("4" + "".join(rng.choice("0123456789") for _ in range(14))), \
            luhn_complete("5" + rng.choice("12345") + "".join(rng.choice("0123456789") for _ in range(13)))
        g = lambda s: " ".join(s[i:i + 4] for i in range(0, 16, 4))
        t = f"ma carte {g(a)} et ma carte {g(b).translate(_AR)}"
        for h in hits(t):
            rest = h.masked
            for v in (a, b):
                rest = rest.replace(v[:4] + "*" * 8 + v[-4:], "", 1)
            assert not [c for c in rest if c.isdigit()], (t, h.masked)


# ---- final fix wave I2: a registry IBAN whose only flaw is a letter glued to an end is claimed, no hit
def _iban(cc, bban): return f"{cc}{98 - int(''.join(str(int(c, 36)) for c in bban + cc + '00')) % 97:02d}{bban}"


def test_a_registry_iban_glued_to_a_letter_is_claimed_without_a_hit():
    rng = random.Random(1202)
    g = lambda s: " ".join(s[i:i + 4] for i in range(0, len(s), 4))
    for _ in range(2000):
        ib = _iban(rng.choice(("DE", "GB")), "".join(rng.choice("0123456789") for _ in range(18)))
        for t in (f"IBAN {g(ib)}auto", f"usertext{g(ib)} merci", f"IBAN {ib}x"):
            assert not hits(t), (t, [(h.detector, h.certainty, h.masked) for h in hits(t)])


def test_a_glued_iban_that_is_no_registry_iban_still_hides_nothing():
    assert one("ma carte ZZ21 4111 1111 1111 1111 12auto exp 12/27", "card").certainty == "near_certain"
    assert not of("FR76 3000 6000 0112 3456 7890 1890", "iban")        # a glued digit is a longer token, as before


# ---- Plan 5 Task 3: the deadline holds on bodies full of sure hits; at most 50 are materialised per
# detector (the decision needs one). Bodies from _support.py, synthetic keys only.
from collections import Counter  # noqa: E402

from _support import bare_rips, g4, labelled_ribs, local_cards, luhn_complete as _luhn_complete, rand, rib_column  # noqa: E402


@pytest.mark.parametrize("make,n", [(bare_rips, 40_000), (labelled_ribs, 15_000), (local_cards, 20_000),
                                    (rib_column, 38_000)])     # rib_column: the layout table check ticks too (N1)
def test_detect_stops_near_its_deadline(make, n):
    text = make(n)
    norm, start = normalise(text, Limits()), time.monotonic()
    try:
        hits = detect(norm, level="universal", deadline=start + 0.8)
    except CannotCheck as exc:
        assert exc.reason == "time_budget"
    else:
        per = Counter(h.detector for h in hits if h.certainty == "near_certain")
        assert per and max(per.values()) <= 50
    print(f"{make.__name__}({n}): {(time.monotonic() - start) * 1000:.0f} ms")
    assert time.monotonic() - start < 0.85


def test_at_most_50_sure_hits_per_detector_are_materialised_and_the_cap_is_recorded():
    from ai_guard.detect import _MAX_SURE
    assert _MAX_SURE == 50
    for n, capped in ((50, set()), (51, {"dz_rip"}), (300, {"dz_rip"})):
        stats: dict = {}
        found = detect(normalise(bare_rips(n), Limits()), level="universal", stats=stats)
        assert Counter(h.detector for h in found if h.certainty == "near_certain") == {"dz_rip": 50 if n > 50 else n}
        assert stats.get("sure_capped", set()) == capped, n


def test_the_cap_is_per_detector_and_leaves_likely_hits_alone():
    text = "voici 00100123012345678938\n" + bare_rips(80) + "\n" + labelled_ribs(3)     # a bare DZ RIB: likely
    stats: dict = {}
    found = detect(normalise(text, Limits()), level="universal", stats=stats)
    sure = Counter(h.detector for h in found if h.certainty == "near_certain")
    assert sure == {"dz_rip": 50, "dz_rib": 3} and stats["sure_capped"] == {"dz_rip"}
    assert [h.certainty for h in found if h.detector == "dz_rib" and h.certainty == "likely"] == ["likely"]


def test_a_card_word_is_kept_when_grouped_cards_pass_the_cap():
    rng = random.Random(1301)
    cards = [_luhn_complete("4" + rand(rng, 14)) for _ in range(70)]
    text = ("\n".join(f"Batch-{i:02d}:\n{g4(c)}" for i, c in enumerate(cards))      # a list: grouping is its only evidence
            + f"\nCeci termine la liste des lots du mois dernier.\nma carte {_luhn_complete('4970' + rand(rng, 11))} exp 12/27")
    found = [h for h in detect(normalise(text, Limits()), level="universal") if h.detector == "card" and h.certainty == "near_certain"]
    assert len(found) == 50 and [h.via for h in found].count("context") == 1      # the one a table never downgrades


# ---- Plan 5 Task 3: the speed-ups give the same hits
import re2 as _re2  # noqa: E402

from _support import dense_32kb, letter_32kb, prose_32kb  # noqa: E402
import ai_guard.library as _library  # noqa: E402
import ai_guard.detect as _detect  # noqa: E402

_MIXED = ("Café ½ — carte\xa04111\xa01111\xa01111\xa01111 exp 12/27 😀 حساب ١٢٣٤ ١٢٣٤ 𝟏𝟐𝟑 ＩＢＡＮ FR76 3000 6000 0112 3456 7890 189\r\n"
          "clé RIB 38 \x85 001 00123 0123456789 clé\n\nrib 38   RIB : 00799999001234567803 ma CIN 01234567 " * 40)


def test_spans_are_finditer_spans():                 # every RE2 pattern of detect and the library, on every kind of text
    patterns = [v for mod in (_detect, _library) for v in vars(mod).values() if isinstance(v, type(_re2.compile("x")))]
    patterns += list(_library._WORD_RX.values())
    assert len(patterns) > 40
    for text in (dense_32kb(), prose_32kb()[:4000], letter_32kb()[:4000], _MIXED, "", "abc"):
        u = _detect._Utf8(text)
        for rx in patterns:
            assert list(_detect._spans(rx, u)) == [m.span() for m in rx.finditer(text)], rx.pattern
            a, b = len(text) // 3, 2 * len(text) // 3
            assert list(_detect._spans(rx, u, a, b)) == [m.span() for m in rx.finditer(text, a, b)], rx.pattern


def _corpus():
    rng = random.Random(1303)
    words = ["RIB", "compte", "carte", "CIB", "exp", "cvv", "IBAN", "clé", "CCP", "SIRET", "SIREN", "ICE", "commande", "CIN", "NIR", ""]
    for _ in range(300):
        parts = []
        for _ in range(rng.randint(1, 30)):
            d = rng.choice((_dz_like(rng), _luhn_complete("4" + rand(rng, 14)), _luhn_complete("7000" + rand(rng, 11)), rand(rng, rng.choice((9, 14, 15, 16, 20, 23)))))
            parts.append(f"{rng.choice(words)} {rng.choice((d, g4(d)))}{rng.choice(('', ' exp 12/27', ' cvv 123'))}")
        yield rng.choice(("\n", " ", "\n\n", " | ")).join(parts)
    yield from (dense_32kb(), _MIXED, bare_rips(80), labelled_ribs(80), local_cards(80))


def _dz_like(rng):
    from _support import dz
    return dz(f"{rng.randint(1, 40):03d}", f"{rng.randint(1, 99998):05d}", rand(rng, 10))


def _keys(hs): return [(h.detector, h.certainty, h.value_id, h.via) for h in hs]


def test_sure_only_gives_the_near_certain_hits_of_a_full_scan():   # the joined view's scan
    for text in _corpus():
        norm = normalise(text, Limits())
        full = [h for h in detect(norm, level="universal") if h.certainty == "near_certain"]
        assert _keys(detect(norm, level="universal", sure_only=True)) == _keys(full), text[:200]


def test_a_context_word_across_a_joint_reads_the_joined_view_whole():
    head = "x " * 50 + "relevé"
    sc = _detect._Scan(head + " " * 300 + "d'identité 00100123012345678938", None)
    sc.only_near([len(head) + 150])            # "relevé ... d'identité" runs across the joint
    assert sc._zones is None and sc._core is None
    head = "x " * 50 + "relevé d'identité"
    sc = _detect._Scan(head + " " * 300 + "00100123012345678938", None)
    sc.only_near([len(head) + 150])
    assert sc._zones == [(0, len(sc.text))] and sc._core == [(0, len(sc.text))]   # one line: all of it



# ---- fix round 1: the joined view's walks are bounded (C1), and only_near's reach is built from, or
# pinned to, the checks it must cover (I1)
def test_only_near_reads_the_view_whole_past_its_budget_or_with_no_joint_inside():
    text = "\n" * 200_000 + "x"
    sc = _detect._Scan(text, None)
    sc.only_near([2000 * (i + 1) for i in range(99)])           # sparse joints, one long blank run
    assert sc._zones is None and sc._core is None
    for joints in ([0], [len(text)], [0, len(text)]):           # no joint inside (M1): nothing set, read whole
        sc = _detect._Scan(text, None)
        sc.only_near(joints)
        assert sc._zones is None
    sc = _detect._Scan(dense_32kb(), None)
    sc.only_near([4])                                            # the dense prompt's one joint
    assert sc._zones is not None and sc._zones[-1][1] < len(sc.text) // 4


def test_reach_is_built_from_the_windows():
    assert _detect._NEAR >= max(_detect._CARD_WINDOW, _library._WINDOW) + 4 + _library._WINDOW
    assert _detect._DETAIL_REACH >= _detect._DETAIL_DATE_SPAN + 2 and _detect._DETAIL_REACH >= _detect._DETAIL_CODE_SPAN + 1


class _Reads(str):
    """A str that records the indexes and slice ends read from it."""
    def __new__(cls, s):
        o = super().__new__(cls, s)
        o.seen = []
        return o

    def __getitem__(self, k):
        if isinstance(k, slice):
            self.seen.append(min(k.stop if k.stop is not None else len(self), len(self)) - 1)
        else:
            self.seen.append(k)
        return str.__getitem__(self, k)


def test_a_card_detail_is_read_within_the_detail_reach():   # only_near's letter-run rule depends on it
    rng = random.Random(1305)
    tails = ["12/27", "05/2026", "123", " : 1234", "-12/27", "12/27/1", "12-2026.5", " 9", "x", ""]
    for _ in range(3000):
        e = rng.randint(0, 6)
        t = _Reads("exp"[:e] + "".join(rng.choice((" ", ":", "\t", rng.choice(tails))) for _ in range(rng.randint(0, 12))) + "1" * 40)
        for cvv in (False, True):
            t.seen.clear()
            _detect._detail_follows(t, e, cvv, len(t))
            assert all(i < e + _detect._DETAIL_REACH for i in t.seen), (str(t), cvv, max(t.seen))


def test_an_arabic_word_looks_through_exactly_the_marks_only_near_follows():
    word = "حساب"
    for cp in range(0x10000):
        c = chr(cp)
        if 0xD800 <= cp <= 0xDFFF:
            continue
        glued = _library._is_mark(c) or _library._is_ar_letter(c)
        assert _library._whole_word(word + c + "ب", 0, 4) is not glued, hex(cp)
        assert _library._whole_word("ب" + c + word, 2, 6) is not glued, hex(cp)


def _zone_patterns():
    """Every pattern a line-local pass gives to zone_spans, recorded while scanning texts that run each pass."""
    seen = {}
    real = _detect._Scan.zone_spans

    def spy(self, rx, groups=False):
        seen[rx.pattern] = rx
        return real(self, rx, groups)
    _detect._Scan.zone_spans = spy
    try:
        for t in (dense_32kb(), _MIXED, "matricule fiscal 1234567/A/B/M/000 CIN AB123456 IBAN FR76 3000 6000 0112 3456 7890 189"):
            detect(normalise(t, Limits()), level="universal")
    finally:
        _detect._Scan.zone_spans = real
    return list(seen.values())


_KEY_RUN_ON = "cl[ée](?:\\s+rib)?"        # KEY_SEP's only way across a line break; only_near's _key_safe follows it


def _line_break_tokens(pattern):
    """The parts of an RE2 pattern that can match a line break (\\n \\r \\v \\f NEL LS PS)."""
    bad, i, n = [], 0, len(pattern)
    breaks = ("\n", "\r", "\x0b", "\x0c", "\x85", "\u2028", "\u2029")
    esc_bad = {"s", "S", "D", "W", "P", "n", "r", "f", "v"}
    while i < n:
        c = pattern[i]
        if c in breaks:
            bad.append(repr(c))
        if c == "\\":
            nxt = pattern[i + 1:i + 2]
            tok = pattern[i:i + 2]
            if nxt == "x":
                tok = pattern[i:pattern.index("}", i) + 1] if pattern[i + 2:i + 3] == "{" else pattern[i:i + 4]
                if int(tok[3:-1] if "{" in tok else tok[2:], 16) in (0x0A, 0x0B, 0x0C, 0x0D, 0x85, 0x2028, 0x2029):
                    bad.append(tok)
            elif nxt == "p":
                tok = pattern[i:pattern.index("}", i) + 1] if pattern[i + 2:i + 3] == "{" else pattern[i:i + 3]
                if tok.strip("\\p{}").startswith("Z"):
                    bad.append(tok)
            elif nxt in esc_bad:
                bad.append(tok)
            i += len(tok)
            continue
        if c == "[" and pattern[i + 1:i + 2] == "^":
            bad.append("[^")
        if c == "(" and pattern[i + 1:i + 2] == "?":
            j = i + 2
            while j < n and pattern[j].isalpha():
                j += 1
            if "s" in pattern[i + 2:j]:
                bad.append(pattern[i:j])
        if c == ".":                                   # outside a class only: a dot inside [] is a dot
            depth = pattern.count("[", 0, i) - pattern.count("\\[", 0, i) - (pattern.count("]", 0, i) - pattern.count("\\]", 0, i))
            if depth <= 0:
                bad.append(".")
        i += 1
    return bad


def test_no_line_local_pattern_runs_across_a_line_break_but_the_layout_key():
    patterns = _zone_patterns()
    assert len(patterns) >= 12
    for rx in patterns:
        assert _line_break_tokens(rx.pattern.replace(_KEY_RUN_ON, "")) == [], rx.pattern
    assert any(_KEY_RUN_ON in rx.pattern for rx in patterns)     # the run-on _key_safe follows is still there
    assert _line_break_tokens(r"a\sb") and _line_break_tokens("a.b") and _line_break_tokens(r"[^0-9]")   # the check sees them
    # and by their matches: a separator turned into a line break never still matches, but for "clé ... RIB"
    corpus = dense_32kb() + _MIXED + "\n".join(f"{v[:3]} {v[3:8]} {v[8:18]} clé {v[18:]}" for v in (bare_rips(30).split("\n")))
    for rx in patterns:
        for m in rx.finditer(corpus):
            v = m.group()
            for k, ch in enumerate(v):
                if ch.isalnum() or "clé" in v.lower() or "cle" in v.lower():
                    continue
                for br in ("\n", "\r", "\x0b", "\x0c", "\x85", "\u2028", "\u2029"):
                    assert rx.fullmatch(v[:k] + br + v[k + 1:]) is None, (rx.pattern, v, k, repr(br))
