"""Attached pages prefer the sign-in address and keep each host's icon."""

from account_links import icon_candidates, open_targets, preferred_target


def test_my_account_dropdown_opens_the_sign_in_page() -> None:
    targets = open_targets(
        "www.t-mobile.com",
        ["https://account.t-mobile.com/signin/v2/"],
        "T-Mobile",
    )
    assert [target.label for target in targets] == ["T-Mobile", "Sign in"]
    assert [target.host for target in targets] == ["www.t-mobile.com", "account.t-mobile.com"]
    chosen = preferred_target(targets)
    assert chosen is not None
    assert chosen.kind == "signin"
    assert chosen.url == "https://account.t-mobile.com/signin/v2/"


def test_related_pages_drop_non_web_addresses_and_duplicates() -> None:
    targets = open_targets(
        "https://gyarney.com",
        ["app://havelock", "https://gyarney.com", "https://havelock.com"],
        "HAVELOCK",
    )
    assert [target.host for target in targets] == ["gyarney.com", "havelock.com"]
    assert preferred_target(targets) is targets[0]


def test_icon_candidates_use_the_page_then_the_usual_files() -> None:
    html = (
        '<link rel="stylesheet" href="/app.css">'
        '<link rel="icon" href="/icons/site.png">'
        '<link href="https://cdn.example.com/apple.png" rel="apple-touch-icon">'
        '<link rel="icon" href="/mark.svg">'
    )
    urls = icon_candidates("example.com", html)
    assert urls[0] == "https://example.com/icons/site.png"
    assert "https://cdn.example.com/apple.png" in urls
    assert not any(url.endswith(".svg") for url in urls)
    assert urls[-3:] == [
        "https://example.com/favicon.ico",
        "https://example.com/apple-touch-icon.png",
        "https://example.com/apple-touch-icon-precomposed.png",
    ]
    assert icon_candidates("") == []
