from types import SimpleNamespace

from intriqo.auth import browser


def test_installed_instances_use_distinct_cookie_names(monkeypatch):
    settings = SimpleNamespace(self_hosted_origin="http://127.0.0.1:8080")
    monkeypatch.setattr(browser, "get_settings", lambda: settings)
    first = browser.cookie_name()
    assert browser.cookie_name() == first

    settings.self_hosted_origin = "http://127.0.0.1:8081"
    assert browser.cookie_name() != first

    settings.self_hosted_origin = "https://intriqo.example.org"
    assert browser.cookie_name().startswith("__Host-intriqo-session-")
