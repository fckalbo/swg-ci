import random
import pytest
from _support import dense_32kb, dz, forms, g4, k97, luhn_complete, rand   # the shared synthetic generators
from ai_guard.decide import decide
from ai_guard.detect import detect
from ai_guard.limits import Limits
from ai_guard.normalise import normalise

def iban(cc, bban): return f"{cc}{98 - int(''.join(str(int(c, 36)) for c in bban + cc + '00')) % 97:02d}{bban}"
def hits(t): return detect(normalise(t, Limits()), level="universal")
def of(t, *dets): return [h for h in hits(t) if h.detector in dets]
def cert(t, det): return [h.certainty for h in of(t, det)]
def never_near(texts):
    for t in texts:
        assert not [h for h in hits(t) if h.certainty == "near_certain"], t
DZ = dz()                                                     # 00100123012345678938
_AR = str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩")

@pytest.mark.parametrize("text", [                            # Review Focus 1
    "001 00123 0123456789 38", "001-00123-0123456789-38", "001.00123.0123456789.38", "001  00123   0123456789  38",
    "001\t00123\t0123456789\t38", "| 001 | 00123 | 0123456789 | 38 |", "001 00123 0123456789 clé 38",
    "001 00123 0123456789 Clé RIB : 38", "001 00123 0123456789 38".translate(_AR),
    f"RIB : {DZ}", f"compte n° {DZ}", f"Relevé d’identité bancaire\n{DZ}", f"RIB {g4(DZ)}", f"{DZ} (RIB)"])
def test_dz_rib_blocks(text):
    assert cert(text, "dz_rib") == ["near_certain"], text
    assert not of(text, "card", "fr_nir", "dz_id")

def test_dz_rib_bare_warns_and_a_bad_key_is_nothing():
    assert cert(f"voici {DZ}", "dz_rib") == ["likely"] and cert(g4(DZ), "dz_rib") == ["likely"]
    bad = DZ[:-2] + "39"
    assert not of(f"RIB {bad}", "dz_rib", "dz_rip") and not of(f"{bad[:3]} {bad[3:8]} {bad[8:18]} {bad[18:]}", "dz_rib")

def test_dz_rip():
    rip = dz("007", "99999", "0012345678")
    assert rip == "00799999001234567803"
    assert cert(f"RIP {rip}", "dz_rip") == ["near_certain"] and cert(f"CCP {rip}", "dz_rip") == ["near_certain"]
    assert cert(f"x {rip}", "dz_rip") == ["near_certain"] and not of(f"RIP {rip}", "dz_rib")   # R54: the Algérie Poste prefix is a second check

def test_dz_rib_mask():
    m = of("RIB : 001 00123 0123456789 38 merci", "dz_rib")[0].masked
    assert "001****8938" in m and "0123456789" not in m and "00123" not in m and len(m) <= 120

def test_dz_rib_inside_a_dz_iban_blocks():                     # Review Focus 2
    ib = iban("DZ", DZ)
    assert ib.startswith("DZ14")
    for t in (ib, g4(ib), f"IBAN {ib}"):
        assert cert(t, "dz_rib") == ["near_certain"] and cert(t, "iban") == ["likely"], t
        assert decide(hits(t), cannot_check=None, cannot_check_action="block").reason == "bank_account"
        assert not of(t, "card", "fr_nir")
    ib = iban("DZ", DZ[:-2] + "39")                            # a valid IBAN around a bad RIB key: warn only
    assert cert(ib, "iban") == ["likely"] and not of(ib, "dz_rib", "dz_rip")

def test_dz_ibans_recall_loop():                               # also proves the parse length (Call 4)
    rng = random.Random(402)
    for _ in range(3000):
        v = dz(rng.choice(("001", "002", "003", "004", "005", "007")), f"{rng.randint(1, 99998):05d}", rand(rng, 10))
        assert cert(g4(iban("DZ", v)), "dz_rib") == ["near_certain"], v

def test_the_rib_layout_alone_is_the_second_check():           # R48, pinned
    rng = random.Random(403)
    for _ in range(3000):
        d = rand(rng, 20)
        ok = int(d[18:]) == k97(d[3:18]) and d[:3] != "000" and d[3:8] != "00000"
        det = "dz_rip" if d.startswith("00799999") else "dz_rib"
        assert cert(f"x {d[:3]} {d[3:8]} {d[8:18]} {d[18:]}", det) == (["near_certain"] if ok else []), d

@pytest.mark.parametrize("tpl", [                              # Review Focus 3
    "N° de commande : {n} — connectez-vous à votre compte", "votre compte client, commande {n}",
    "Order {n} - see it in your account", "suivi colis {n} (compte Amazon)", "رقم الطلب {n} في حسابك"])
def test_order_numbers_that_pass_the_key_never_block(tpl):
    rng = random.Random(f"rf3|{tpl}")
    never_near(tpl.format(n=dz(f"{rng.randint(1, 999):03d}", f"{rng.randint(1, 99999):05d}", rand(rng, 10)))
               for _ in range(3000))

@pytest.mark.parametrize("word", ["رقم الحساب", "رقم حسابي", "حسابك", "بالحساب", "وحسابه", "للحساب", "الحسابات", "حـساب", "الحِساب"])
def test_arabic_account_words(word):                           # Review Focus 4
    assert cert(f"{word} {DZ}", "dz_rib") == ["near_certain"], word

@pytest.mark.parametrize("word", ["محاسب", "كحساب", "حسابية"])
def test_arabic_words_that_are_not_account_labels(word):
    assert cert(f"{word} {DZ}", "dz_rib") == ["likely"], word

@pytest.mark.parametrize("n", [20, 23, 24])
def test_random_long_numbers_without_an_account_word_never_block(n):
    rng = random.Random(410 + n)
    words = ("ref", "commande", "tracking", "order", "id", "طلب", "", "total")
    never_near(f"{rng.choice(words)} {forms(rng, rand(rng, n))} merci" for _ in range(3000))

def _phone(rng):                                               # DZ, FR, MA, TN numbers as people write them
    two = lambda k: " ".join(f"{rng.randint(0, 99):02d}" for _ in range(k))
    return rng.choice((f"0{rng.choice('567')}{rng.randint(10, 99)} {two(3)}", f"+213 {rng.choice('567')} {two(4)}",
                       f"0{rng.randint(1, 7)} {two(4)}", f"+212 6 {two(4)}", f"+216 {rng.randint(20, 99)} {rng.randint(100, 999)} {rng.randint(100, 999)}",
                       f"0{rng.choice('567')}{rand(rng, 8)}"))
def _amount(rng): return f"{rng.randint(1, 999)} {rng.randint(100, 999)} {rng.randint(100, 999)},{rng.randint(10, 99)} DA"

@pytest.mark.parametrize("item", [_phone, _amount])
@pytest.mark.parametrize("label", ["compte", "RIB", "رقم الحساب", "account"])
def test_phone_and_amount_lists_next_to_account_words_never_block(label, item):
    rng = random.Random(f"{label}|{item.__name__}")
    never_near(f"{label} : " + rng.choice((" ", " - ", ", ", " / ")).join(item(rng) for _ in range(rng.randint(2, 4)))
               for _ in range(3000))

def test_tables_of_long_numbers_never_block():
    rng = random.Random(416)
    for _ in range(500):                                       # 500 tables x 6-12 rows: over 3,000 rows
        rows = ["Référence | Date | Montant"] + [
            f"{forms(rng, rand(rng, rng.choice((20, 23, 24))))} | {rng.randint(1, 28):02d}/{rng.randint(1, 12):02d} | {rng.randint(10, 99999)},00"
            for _ in range(rng.randint(6, 12))]
        never_near(["\n".join(rows)])


# ---- beyond the brief: word matching, claims and the real time budget

def test_the_longest_word_wins():
    assert cert(f"حسابها {DZ}", "dz_rib") == ["near_certain"]       # not cut to حسابه and dropped
    assert cert(f"حساب طلبية {DZ}", "dz_rib") == ["likely"]         # the nearer طلبية is not cut to طلب

def test_words_near_counts_whole_words_wholly_within_40_characters():
    from ai_guard.library import Words
    def near(t):
        a = t.index("1")
        return Words(t).near("account", a, a + 1)
    assert near("rib" + " " * 37 + "1") and not near("rib" + " " * 38 + "1")
    assert near("1" + " " * 37 + "rib") and not near("1" + " " * 38 + "rib")
    assert near("1 RIB") and not near("xrib 1") and not near("1 ribx")

def test_claims_match_a_brute_force_overlap_check():
    from ai_guard.detect import _Scan
    rng = random.Random(404)
    for _ in range(500):
        sc, spans = _Scan("", None), []
        for _ in range(rng.randint(1, 30)):
            a = rng.randint(0, 200)
            spans.append((a, a + rng.randint(1, 30)))
            sc.claim(*spans[-1])
            for _ in range(5):
                qa = rng.randint(0, 230)
                qb = qa + rng.randint(1, 20)
                assert sc.in_claimed(qa, qb) == any(qa < sb and sa < qb for sa, sb in spans)

def test_claims_that_land_before_earlier_ones_stay_cheap():        # no rebuild per claim (quadratic)
    import time
    from ai_guard.detect import _Scan
    sc = _Scan("", None)
    for i in range(5000):                                     # IBAN claims, scanned first, later in the text
        sc.claim(50_000 + 10 * i, 50_005 + 10 * i)
    t0 = time.perf_counter()
    for i in range(5000):                                     # then the library: look up, claim, look up
        assert not sc.in_claimed(10 * i, 10 * i + 5)
        sc.claim(10 * i, 10 * i + 5)
        assert sc.in_claimed(10 * i + 4, 10 * i + 9)
    assert time.perf_counter() - t0 < 0.25

def test_thousands_of_rib_lines_between_iban_lines_fit_the_real_budget(monkeypatch):
    import time
    import ai_guard.detect as detect_module
    rng = random.Random(405)
    ribs = [dz(account=rand(rng, 10)) for _ in range(1600)]
    text = "\n".join(f"i;AT61 1904 3002 3457 3201\nRIB : {v}" for v in ribs)    # IBANs claimed first, each RIB between them
    stats: dict = {}
    found = detect(normalise(text, Limits()), level="universal", deadline=time.monotonic() + 0.8, stats=stats)   # never CannotCheck
    assert len([h for h in found if (h.detector, h.certainty) == ("dz_rib", "near_certain")]) == 50     # Plan 5: 50 are built
    assert stats["sure_capped"] == {"dz_rib"}
    monkeypatch.setattr(detect_module, "_MAX_SURE", 10**6)                                        # every one is still found
    found = detect(normalise(text, Limits()), level="universal", deadline=time.monotonic() + 0.8)
    assert len([h for h in found if (h.detector, h.certainty) == ("dz_rib", "near_certain")]) == len(set(ribs))


# ---- pre-review change (controller ruling on concern 1): inside a table of other numbers the layout
# is no second check; the account-label and RIP-prefix routes still are

_ROW_SEPS = (" | ", ";", "\t")
def _rib_ok(d): return int(d[18:]) == k97(d[3:18]) and d[:3] != "000" and d[3:8] != "00000"
def _layout(d, sep=" "): return sep.join((d[:3], d[3:8], d[8:18], d[18:]))
def _customer(rng):                                            # id, postcode, mobile, 2 digits: fails the RIB key
    while True:
        d = f"{rand(rng, 3)}{rng.randint(1000, 98999):05d}0{rng.choice('567')}{rand(rng, 8)}{rand(rng, 2)}"
        if not _rib_ok(d):
            return d

def test_a_customer_table_never_blocks_even_where_a_row_passes_the_key():
    rng = random.Random(420)
    rows_seen = 0
    for _ in range(500):
        sep = rng.choice(_ROW_SEPS)
        rows = [_customer(rng) for _ in range(rng.randint(2, 12))]
        rows[rng.randrange(len(rows))] = dz(f"{rng.randint(1, 999):03d}", f"{rng.randint(1000, 98999):05d}",
                                            f"0{rng.choice('567')}{rand(rng, 8)}")      # one planted row passes
        table = rng.choice(("\n", "\r\n", "\n\n")).join(_layout(d, sep) for d in rows)
        never_near([table])
        assert cert(table, "dz_rib") == ["likely"], table
        rows_seen += len(rows)
    assert rows_seen > 3000

def test_a_column_of_real_ribs_blocks_on_every_row():
    rng = random.Random(421)
    for sep in (" ", *_ROW_SEPS):
        ribs = [dz(f"00{rng.randint(1, 5)}", f"{rng.randint(1, 99998):05d}", rand(rng, 10)) for _ in range(5)]
        assert cert("\n".join(_layout(v, sep) for v in ribs), "dz_rib") == ["near_certain"] * 5, sep
    assert cert(f"Bonjour,\n{_layout(DZ)}\n12 rue X, 16000 Alger", "dz_rib") == ["near_certain"]   # prose lines are no table

def test_the_label_and_rip_routes_still_block_inside_a_customer_table():
    rng = random.Random(422)
    rib = dz("001", "16000", f"05{rand(rng, 8)}")
    rip = dz("007", "99999", rand(rng, 10))
    for sep in _ROW_SEPS:
        above, below = _layout(_customer(rng), sep), _layout(_customer(rng), sep)
        assert cert(f"{above}\n{_layout(rib, sep)}\n{below}", "dz_rib") == ["likely"], sep
        assert cert(f"{above}\nRIB {_layout(rib, sep)}\n{below}", "dz_rib") == ["near_certain"], sep
        assert cert(f"{above}\n{_layout(rip, sep)}\n{below}", "dz_rip") == ["near_certain"], sep


# ---- Task 5: French RIB (5-5-11-2)

def fr(bank="30006", branch="00001", account="12345678901"): return f"{bank}{branch}{account}{k97(bank + branch + account):02d}"
FR = fr()                                                      # 30006000011234567890189
SWIFT_FR = "20041010050500013M02606"                           # BBAN of the SWIFT registry example FR1420041010050500013M02606

@pytest.mark.parametrize("text", [                             # Review Focus 1
    "30006 00001 12345678901 89", "30006-00001-12345678901-89", "30006\t00001\t12345678901\tclé 89",
    "20041 01005 0500013M026 06", "20041 01005 0500013m026 06", f"RIB : {FR}", f"RIB {SWIFT_FR}", f"compte {g4(FR)}"])
def test_fr_rib_blocks(text):
    assert cert(text, "fr_rib") == ["near_certain"], text
    assert not of(text, "card", "fr_nir", "dz_id")

def test_fr_rib_bare_warns_and_bad_key_is_nothing():
    assert cert(f"x {FR}", "fr_rib") == ["likely"]
    assert not of(f"RIB {FR[:-2]}88", "fr_rib") and not of("30006 00001 12345678901 88", "fr_rib")

def test_fr_rib_mask():
    m = of("RIB 30006 00001 12345678901 89 merci", "fr_rib")[0].masked
    assert "30006****0189" in m and "12345678901" not in m

def test_no_fr_rib_inside_a_fr_iban():                          # Review Focus 2
    for t in ("IBAN FR76 3000 6000 0112 3456 7890 189", "FR1420041010050500013M02606"):
        assert [(h.detector, h.certainty) for h in hits(t) if h.reason == "bank_account"] == [("iban", "near_certain")]

@pytest.mark.parametrize("gap", ["\t", " " * 8])
def test_fr_rib_in_a_bank_detail_block(gap):                   # Review Focus 5
    block = ("RELEVÉ D'IDENTITÉ BANCAIRE\nTitulaire : SARL Exemple\nDomiciliation : Agence Centre\n"
             f"Code banque{gap}Code guichet{gap}N° de compte{gap}Clé RIB\n30006{gap}00001{gap}12345678901{gap}89\n"
             "IBAN : FR76 3000 6000 0112 3456 7890 189\nBIC : EXMPFRPPXXX")
    hs = hits(block)
    assert sorted((h.detector, h.certainty) for h in hs if h.reason == "bank_account") == [("fr_rib", "near_certain"), ("iban", "near_certain")]
    assert not [h for h in hs if h.detector in ("card", "fr_nir", "dz_id", "local_card")]
    assert decide(hs, cannot_check=None, cannot_check_action="block").reason == "bank_account"
    masks = " | ".join(h.masked for h in hs)
    assert "12345678901" not in masks and "6000 0112" not in masks and "0112 3456" not in masks

def _fr_row(d): return " ".join((d[:5], d[5:10], d[10:21], d[21:]))

def test_a_fr_layout_between_failing_rows_is_likely():          # controller ruling, as for DZ
    bad1, bad2 = "30006 00001 12345678901 88", "30006 00002 12345678902 11"
    assert not of(bad1, "fr_rib") and not of(bad2, "fr_rib")
    assert cert(f"{bad1}\n{_fr_row(FR)}\n{bad2}", "fr_rib") == ["likely"]
    assert cert(f"{bad1}\nRIB {_fr_row(FR)}\n{bad2}", "fr_rib") == ["near_certain"]

def test_a_column_of_fr_ribs_blocks_on_every_row():
    rng = random.Random(501)
    ribs = [fr(f"3000{rng.randint(1, 9)}", f"{rng.randint(1, 99999):05d}", rand(rng, 11)) for _ in range(3)]
    assert cert("\n".join(_fr_row(v) for v in ribs), "fr_rib") == ["near_certain"] * 3


# ------------------------------------------------------------------ Task 6: warn-only formats
MA = "011780000012345678901296"        # research §5 synthetic; structure only
TN = "10006000012345678981"            # research §8 synthetic; not a valid DZ RIB

def test_moroccan_rib_only_warns():
    for t in (f"RIB {MA}", "RIB : 011 780 0000123456789012 96", f"رقم الحساب {MA}", f"compte {g4(MA)}"):
        assert cert(t, "ma_rib") == ["likely"], t
        assert not [h for h in hits(t) if h.certainty == "near_certain"] and not of(t, "card", "fr_nir")
    assert not of(f"x {MA}", "ma_rib") and not of(f"commande {MA}", "ma_rib")
    assert "011****1296" in of(f"RIB {MA}", "ma_rib")[0].masked

def test_moroccan_iban_is_one_likely_iban_hit():
    ib = iban("MA", MA)
    assert ib.startswith("MA64")
    assert [(h.detector, h.certainty) for h in hits(f"IBAN {g4(ib)}") if h.reason == "bank_account"] == [("iban", "likely")]

def test_tunisian_rib_only_warns():
    assert cert(f"RIB {TN}", "tn_rib") == ["likely"] and cert("RIB 10 006 0000123456789 81", "tn_rib") == ["likely"]
    assert not of(f"x {TN}", "tn_rib") and not of(f"RIB {DZ}", "tn_rib")

def test_tunisian_iban_blocks_as_iban_only():                  # Review Focus 2; SWIFT registry example
    hs = hits("IBAN TN59 1000 6035 1835 9847 8831")
    assert [(h.detector, h.certainty) for h in hs if h.reason == "bank_account"] == [("iban", "near_certain")]

def test_ccp():
    for t in ("CCP 0012345678 clé 28", "mon CCP : 12345678/45", "الحساب البريدي 0012345678 مفتاح 28", "compte courant postal 0012345678-28"):
        assert cert(t, "dz_ccp") == ["likely"], t
    assert not of("ref 0012345678 clé 28", "dz_ccp") and not of("CCP 06 12 34 56 78", "dz_ccp")
    assert "00****28" in of("CCP 0012345678 clé 28", "dz_ccp")[0].masked


@pytest.mark.parametrize("t", ["CCP 0012345678 28", "CCP 12345678-28", "CCP 0012345678/28", "CCP: 0012345678 28", "CCP 123 clé 45"])
def test_short_ccp_texts_are_seen(t):
    assert cert(t, "dz_ccp") == ["likely"], t

@pytest.mark.parametrize("t", ["mon ccp 12/05/2024 date d'ouverture", "Merci de verser sur le CCP le 12/05", "Réunion CCP du 12-05 à Alger"])
def test_ccp_never_reads_a_date(t):
    assert not of(t, "dz_ccp"), t


# ---- Task 7: identifiers and the business_id reason
SIREN = luhn_complete("73282932")                              # synthetic
SIRET = luhn_complete(SIREN + "0001")

def test_siren_and_siret_are_recorded_never_blocked():
    for t, det in ((f"SIREN {SIREN}", "siren"), (f"SIREN : {SIREN[:3]} {SIREN[3:6]} {SIREN[6:]}", "siren"),
                   (f"SIRET {SIRET}", "siret"), (f"RCS Paris {SIREN}", "siren")):
        (h,) = of(t, det)
        assert (h.certainty, h.reason) == ("likely", "business_id"), t
    assert not of(f"SIRET {SIRET}", "card")                    # claimed: a SIRET is not also a likely card
    assert not of(SIREN, "siren") and not of(f"SIREN {SIREN[:-1]}{(int(SIREN[-1]) + 1) % 10}", "siren")

@pytest.mark.parametrize("text,det,reason,mask", [
    ("ICE 001234567000089", "ma_ice", "business_id", "00****89"), ("IF : 12345678", "ma_if", "business_id", "1****8"),
    ("RC n° 123456 Casablanca", "ma_rc", "business_id", "1****6"), ("CNSS 123456789", "ma_cnss", "national_id", "1****9"),
    ("CIN AB123456", "ma_cin", "national_id", "A****6"), ("رقم البطاقة الوطنية J123456", "ma_cin", "national_id", "J****6"),
    ("matricule fiscal 1234567/A/B/M/000", "tn_mf", "business_id", "12****00"), ("MF: 1234567ABM000", "tn_mf", "business_id", "12****00"),
    ("CIN 01234567", "tn_cin", "national_id", "0****7"), ("بطاقة التعريف 01234567", "tn_cin", "national_id", "0****7")])
def test_identifier_with_its_word(text, det, reason, mask):
    (h,) = of(text, det)
    assert (h.certainty, h.reason) == ("likely", reason) and mask in h.masked

ID_DETECTORS = ("siren", "siret", "ma_ice", "ma_if", "ma_rc", "ma_cnss", "ma_cin", "tn_mf", "tn_cin")

@pytest.mark.parametrize("text", ["x 001234567000089 y", "if 12345678 then", "RC 2 is out", "ice 001234567000089",
                                  "AB123456", "1234567/A/B/M/000", "tel 01234567", "mf 1234567ABM000"])
def test_identifier_without_its_word_is_nothing(text):
    assert not of(text, *ID_DETECTORS), text

def test_random_numbers_in_prose_make_no_identifier_hit():
    rng = random.Random(701)
    for _ in range(3000):
        t = f"le dossier {rand(rng, rng.randint(4, 15))} est prêt, total {rng.randint(1, 99999)} DA"
        assert not of(t, *ID_DETECTORS), t

def test_library_latency_on_a_32kb_prompt_full_of_numbers_and_words():
    import time
    norm = normalise(dense_32kb(), Limits())
    detect(norm, level="universal")
    t0 = time.perf_counter()
    for _ in range(20):
        detect(norm, level="universal")
    ms = (time.perf_counter() - t0) / 20 * 1000
    print(f"LATENCY_MS {ms:.1f}")
    assert ms < 50


# ---- Task 8: local cards (CIB, Edahabia) without a BIN list
LOCAL = luhn_complete("700012345678901")                       # 7000123456789010: no international brand starts with 0, 1, 7, 8 or 9
@pytest.mark.parametrize("text", [f"carte CIB {LOCAL}", f"Edahabia {g4(LOCAL)}", f"carte bancaire {LOCAL}", f"{LOCAL} exp 12/27", f"{LOCAL} cvv 123", f"بطاقة بنكية {LOCAL}",
                                  f"البطاقة الذهبية {LOCAL}", f"بطاقة ذهبية {LOCAL}", f"{LOCAL} expiry 12/2027"])
def test_local_card_recall(text):
    assert cert(text, "local_card") == ["near_certain"], text

def test_local_card_needs_16_digits_in_card_groups():
    assert not of(f"carte CIB {luhn_complete('70001234567890')}", "local_card")      # 15 digits
    assert not of(f"carte CIB {LOCAL[:6]} {LOCAL[6:]}", "local_card")                # not a card grouping
    assert cert(f"x {g4(LOCAL)}", "local_card") == []                                # never on grouping alone (R49)

def test_bank_card_words_help_brand_cards():
    assert [h.certainty for h in of("Edahabia 4111111111111111", "card")] == ["near_certain"]

@pytest.mark.parametrize("label", ["carte fidélité", "carte SIM", "carte cadeau", "gift card", "loyalty card",
                                   "carte", "card", "بطاقة", "livrée le 12/05"])
def test_16_digit_luhn_numbers_next_to_non_payment_words_never_block(label):
    rng = random.Random(f"lc|{label}")
    never_near(f"{label} {rng.choice((lambda s: s, g4))(luhn_complete(rng.choice('01789') + rand(rng, 14)))}"
               for _ in range(3000))

@pytest.mark.parametrize("text", [f"{LOCAL} exp", f"cvv {LOCAL}", f"{LOCAL} exp 13/27", f"{LOCAL} cvv 12", f"{LOCAL} cvv 12345"])
def test_weak_card_words_need_their_detail(text):
    assert not of(text, "local_card"), text

@pytest.mark.parametrize("label", ["carte cadeau {n} exp 12/27", "gift card {n} exp 12/2027",
                                   "carte fidélité {n} expire le 31/12/2027", "loyalty card {n}, expiry 12/27",
                                   "carte SIM {n} cvv 123", "بطاقة الوفاء الذهبية {n}", "العضوية الذهبية رقم {n}",
                                   "réf exp {n}", "Exp : SARL Atlas, Alger. Colis n° {n}",
                                   "5 ans d'exp, matricule {n}", "Lot CVC, devis n° {n}", '{{"iat": 1700000000000000, "exp": {n}}}'])
def test_weak_words_and_gold_labels_never_block(label):
    rng = random.Random(f"weak|{label}")
    never_near(label.format(n=rng.choice((lambda s: s, g4))(luhn_complete(rng.choice('01789') + rand(rng, 14))))
               for _ in range(3000))

def test_cvv_never_reads_the_numbers_own_first_group():
    assert not [h for h in hits(f"cvv {g4(LOCAL)}") if h.certainty == "near_certain"]
    assert not [h for h in hits(f"CVC {g4(LOCAL)}") if h.certainty == "near_certain"]
    assert cert(f"cvv 123, {g4(LOCAL)}", "local_card") == ["near_certain"]   # "123 7000..." would be one digit run

@pytest.mark.parametrize("label", ["cvv", "CVC", "Lot CVC", "cvv:", "cvc :"])
def test_cvv_before_a_grouped_number_never_blocks(label):
    rng = random.Random(f"cvvg|{label}")
    never_near(f"{label} {g4(luhn_complete(rng.choice('01789') + rand(rng, 14)))}" for _ in range(3000))

@pytest.mark.parametrize("label", ["carte de fidélité", "carte-cadeau", "cartes cadeaux", "gift cards", "loyalty cards",
                                   "بطاقة هدية", "بطاقة الولاء", "carte fidelite", "CARTE SIM", "cartes SIM"])
@pytest.mark.parametrize("tail", ["exp 12/27", "cvv 123"])
def test_non_payment_labels_veto_weak_words(label, tail):
    rng = random.Random(f"np|{label}|{tail}")
    never_near(f"{label} {rng.choice((lambda s: s, g4))(luhn_complete(rng.choice('01789') + rand(rng, 14)))} {tail}"
               for _ in range(1000))

def test_a_strong_word_wins_over_a_non_payment_label():
    assert cert(f"carte cadeau CIB {LOCAL}", "local_card") == ["near_certain"]


# ---- final fix wave I1: a second account in Arabic-Indic or full-width digits never shows raw in a mask
_FW = str.maketrans("0123456789", "０１２３４５６７８９")

def _no_digit_beside_the_masks(t, values, masks):
    """Every mask of t holds no decimal digit (any script) except the first and last characters its own
    value and the other planted values may show (their own masks)."""
    for h in hits(t):
        rest = h.masked
        for v in values:
            for m in masks(v):
                rest = rest.replace(m, "", 1)
        assert not [c for c in rest if c.isdigit()], (t, h.detector, h.masked)

@pytest.mark.parametrize("digits", [_AR, _FW], ids=["arabic-indic", "full-width"])
def test_a_second_rib_in_other_digits_never_shows_in_a_mask(digits):
    rng = random.Random(f"i1|{digits[48]}")
    for _ in range(2000):
        a, b = (dz(f"{rng.randint(1, 40):03d}", f"{rng.randint(1, 99998):05d}", rand(rng, 10)) for _ in range(2))
        t = f"Virement du RIB {_layout(a)} vers le RIB {_layout(b).translate(digits)}"
        _no_digit_beside_the_masks(t, (a, b), lambda v: (v[:3] + "****" + v[-4:],))

def test_an_arabic_indic_card_next_to_a_rib_never_shows_in_the_rib_mask():
    rng = random.Random(1102)
    for _ in range(2000):
        a = dz(f"{rng.randint(1, 40):03d}", f"{rng.randint(1, 99998):05d}", rand(rng, 10))
        c = luhn_complete("4" + rand(rng, 14))
        t = f"RIB {_layout(a)} et ma carte {g4(c).translate(_AR)}"
        _no_digit_beside_the_masks(t, (a, c), lambda v: (v[:3] + "****" + v[-4:], v[:4] + "*" * 8 + v[-4:]))


# ---- final fix wave I2 (a): a valid RIB whose only flaw is a letter glued to an end (the reader's
# joined view glues the next string on: "...38auto") is claimed with no hit, so no card reads its digits
def test_a_valid_rib_glued_to_a_letter_is_claimed_without_a_hit():
    rng = random.Random(1201)
    forms_ = (lambda v: _layout(v), g4, lambda v: v)
    for _ in range(2000):
        d = dz(f"{rng.randint(1, 40):03d}", f"{rng.randint(1, 99998):05d}", rand(rng, 10))
        f = fr(str(rng.randint(10000, 99999)), f"{rng.randint(1, 99999):05d}", rand(rng, 11))
        for v, write in ((d, rng.choice(forms_)), (f, rng.choice((_fr_row, g4, lambda v: v)))):
            for t in (f"Bonjour, voici mon RIB : {write(v)}auto", f"usertext{write(v)} merci"):
                assert not hits(t), (t, [(h.detector, h.certainty, h.masked) for h in hits(t)])

def test_a_glued_rib_with_a_bad_key_or_a_digit_beside_is_not_claimed():
    from ai_guard.detect import _Scan
    from ai_guard.library import scan_library
    for t in (f"RIB {_layout(DZ[:-2] + '39')}auto", f"RIB 7 {_layout(DZ)}auto"):
        sc = _Scan(t, None)
        scan_library(sc)
        assert not sc._claim_starts, t
    sc = _Scan(f"RIB {_layout(DZ)}auto", None)
    scan_library(sc)
    assert sc._claim_starts and not sc.pend                    # claimed, and no hit


# ---- final fix wave I3: a customer table whose columns vary in width is a table too. A row counts as
# a table row when the nearest filled line above or below holds 1-4, 4-6, 9-11 and 1-3 digit groups
# (a whole number) that are not a passing DZ RIB.
def _table_row(rng, sep):
    """id, postcode, mobile, quantity, with the first and last columns of varying width."""
    idw = rng.choice((1, 2, 3, 4))
    return sep.join((str(rng.randint(10 ** (idw - 1), 10 ** idw - 1)), f"{rng.randint(1000, 48999):05d}",
                     "0" + rng.choice("567") + rand(rng, 8), str(rng.randint(1, rng.choice((99, 150, 999))))))

def _passes(row, sep):
    d = row.replace(sep, "")
    return len(d) == 20 and [len(g) for g in row.split(sep)] == [3, 5, 10, 2] and _rib_ok(d)

@pytest.mark.parametrize("sep", [" | ", "\t", " "], ids=["pipe", "tab", "space"])
def test_a_table_with_varying_column_widths_never_blocks(sep):
    rng = random.Random(f"i3|{sep!r}")
    for _ in range(3000):
        rows = []
        for _ in range(rng.randint(2, 12)):
            row = _table_row(rng, sep)
            while _passes(row, sep):                           # redraw: only the planted row passes
                row = _table_row(rng, sep)
            rows.append(row)
        rows[rng.randrange(len(rows))] = sep.join((                      # one planted row passes the key
            *_layout(dz(f"{rng.randint(100, 999)}", f"{rng.randint(1000, 48999):05d}", "0" + rng.choice("567") + rand(rng, 8))).split(" "),))
        table = "\n".join([sep.join(("N°", "Code postal", "Téléphone", "Qté")), *rows])
        never_near([table])
        assert cert(table, "dz_rib") == ["likely"], table

def test_a_column_of_real_ribs_still_blocks_on_every_row_under_the_wider_table_rule():
    rng = random.Random(1301)
    for _ in range(300):
        sep = rng.choice((" ", *_ROW_SEPS))
        ribs = [dz(f"00{rng.randint(1, 5)}", f"{rng.randint(1, 99998):05d}", rand(rng, 10)) for _ in range(rng.randint(2, 12))]
        assert cert("\n".join(_layout(v, sep) for v in ribs), "dz_rib") == ["near_certain"] * len(set(ribs)), sep


# ---- final fix wave I4: the French account group holds at most 2 letters (a precision rule from
# observed account formats, not a published one), so an 11-letter word is not an account
def _town(rng, n): return rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ") + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(n - 1))

def test_french_commune_tables_never_block():
    rng = random.Random(1401)
    for _ in range(3000):
        rows = ["CP | Code INSEE | Commune | Dép"]
        for _ in range(rng.randint(6, 20)):
            d = rng.randint(1, 95)
            rows.append(f"{d:02d}{rng.randint(0, 999):03d} | {d:02d}{rng.randint(1, 999):03d} | {_town(rng, rng.randint(5, 15))} | {d:02d}")
        never_near(["\n".join(rows)])

@pytest.mark.parametrize("sep", [" ", "\t"])
def test_a_postcode_insee_code_and_an_11_letter_town_on_one_line_never_block(sep):
    rng = random.Random(f"i4|{sep!r}")
    for _ in range(3000):
        d = rng.randint(1, 95)
        never_near([sep.join((f"{d:02d}{rng.randint(0, 999):03d}", f"{d:02d}{rng.randint(1, 999):03d}", _town(rng, 11), f"{d:02d}"))])

def test_the_fr_account_letter_cap():
    for account, ok in (("0500013M026", True), ("123456789AB", True), ("12345678ABC", False), ("Ofpohkpjbxx", False)):
        v = fr(account=account)
        assert cert(f"RIB {_fr_row(v)}", "fr_rib") == (["near_certain"] if ok else []), account
        assert cert(f"RIB {v}", "fr_rib") == (["near_certain"] if ok else []), account


# ---- final fix wave M1: a word cap counts whole words, not the substrings the whole-word rule rejects
def test_word_caps_count_whole_words_only():
    from ai_guard.library import Words
    from ai_guard.limits import CannotCheck
    for text, kind in (("exp " * 20_001, "card_detail"), ("ICE " * 20_001, "ice"), ("cin " * 20_001, "cin")):
        with pytest.raises(CannotCheck) as e:
            Words(text).has(kind)
        assert e.value.reason == "over_cap", kind
    assert Words("exp " * 20_000).has("card_detail")
    for text, kind in (("export " * 20_001, "card_detail"), ("expect(x) " * 20_001, "card_detail"),
                       ("SERVICE " * 20_001, "ice"), ("announcing pricing " * 20_001, "cin")):
        assert not Words(text).has(kind), kind

def test_long_logs_and_test_files_are_checked_not_cannot_check():          # final review probe p9
    import json as _j
    from _support import POL, meta
    from ai_guard.pipeline import check_request
    ts = luhn_complete("173280000000000")                      # a 16-digit Luhn timestamp: the card-word lookups run
    for t in ("".join(f"  expect(wrapper.find('x{i}')).toBe(true);\n" for i in range(21000)) + f"const t = {ts};\n",
              "".join(f"announcing pricing {i}\n" for i in range(21000)) + f"CIN {ts}\n",
              "".join(f"2026-11-28 SERVICE up {i}\n" for i in range(21000)) + f"ICE {ts[:15]}\n"):
        body = _j.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": t}]}).encode()
        o = check_request(meta(), body, True, POL, Limits())
        assert o.decision.reason != "cannot_check", t[:40]


# ---- final fix wave M5: more ways to write the local-card words
@pytest.mark.parametrize("text", [f"mes cartes bancaires {g4(LOCAL)}", f"Cartes Bancaires : {LOCAL}", f"carte Dahabia {g4(LOCAL)}",
                                  f"edahabiya {LOCAL}", f"Eddahabia {g4(LOCAL)}", f"بالبطاقة الذهبية {g4(LOCAL)}",
                                  f"وبطاقة بنكية {LOCAL}", f"بالبطاقة البنكية {LOCAL}"])
def test_local_card_words_with_plurals_spellings_and_prefixes(text):
    assert cert(text, "local_card") == ["near_certain"], text

def test_a_prefix_on_a_multi_word_arabic_entry_is_the_first_word_only():
    from ai_guard.library import Words
    assert Words("والحساب البريدي").has("ccp") and Words("ببطاقة الوفاء").has("non_pay")
    assert not Words("الحساب البريديات").has("ccp") and not Words("كالبطاقة الذهبية").has("local_card")
