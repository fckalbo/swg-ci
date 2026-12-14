from train.dataset_build import _assign_split, split_domains_overlap
from train.registered_domain import registered_domain


def test_ccTLD_and_platform_suffixes() -> None:
    assert registered_domain("https://www.news.bbc.co.uk/x") == "bbc.co.uk"
    assert registered_domain("https://fanpage-case.vercel.app/") == "fanpage-case.vercel.app"
    assert registered_domain("http://google.com/") == "google.com"
    assert registered_domain("sub.shop.example.com") == "example.com"


def test_holdout_domain_never_train() -> None:
    holdout = {"google.com": "tranco_top2000", "evil.test": "openphish_fresh"}
    assert _assign_split("google.com", holdout) == "test"
    assert _assign_split("evil.test", holdout) == "test"
    other = _assign_split("unseen-example.org", holdout)
    assert other in {"train", "val"}


def test_split_overlap_helper() -> None:
    a = [{"domain": "a.com"}, {"domain": "b.com"}]
    b = [{"domain": "b.com"}, {"domain": "c.com"}]
    assert split_domains_overlap(a, b) == {"b.com"}
