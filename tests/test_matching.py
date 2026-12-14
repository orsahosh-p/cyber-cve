import pytest

from server.api.tester import is_match, name_key


def products(*pairs):
    return {"products": [{"vendor": v, "product": p, "version_end": None} for v, p in pairs]}


@pytest.mark.parametrize("name, key", [
    ("Linux-Kernel", "linuxkernel"),
    ("linux_kernel", "linuxkernel"),
    ("tew-814dap_firmware", "tew814dap"),
    ("", ""),
])
def test_name_key(name, key):
    assert name_key(name) == key


@pytest.mark.parametrize("expected, got", [
    (("linux", "linux_kernel"), ("linux", "linux-kernel")),
    (("linux", "linux_kernel"), ("Linux", "Linux Kernel")),
    (("linux", "linux_kernel"), ("linux", "linux")),
    (("linux", "linux_kernel"), ("linux", "kernel")),
    (("tenda", "w6-s_firmware"), ("tenda", "w6_s")),
    (("google", "android"), ("android", "android")),
])
def test_same_product(expected, got):
    assert is_match("products", products(expected), products(got))


@pytest.mark.parametrize("expected, got", [
    (("tenda", "ac10"), ("tenda", "wh450")),
    (("apache", "tomcat"), ("nginx", "nginx")),
])
def test_different_product(expected, got):
    assert not is_match("products", products(expected), products(got))


def test_one_matching_product_is_enough():
    expected = products(("google", "android"), ("google", "chrome"))
    assert is_match("products", expected, products(("google", "chrome"), ("acme", "other")))


def test_empty_products_do_not_match():
    assert not is_match("products", products(("a", "abc")), products())


def test_short_names_are_ignored():
    assert not is_match("products", products(("x", "ab")), products(("y", "abc")))


def test_cwe_needs_one_common_id():
    assert is_match("cwe", {"cwe": ["CWE-79", "CWE-80"]}, {"cwe": ["CWE-80"]})
    assert not is_match("cwe", {"cwe": ["CWE-79"]}, {"cwe": ["CWE-89"]})


def test_enum_fields_are_exact():
    assert is_match("attack_vector", {"attack_vector": "NETWORK"}, {"attack_vector": "NETWORK"})
    assert not is_match("attack_vector", {"attack_vector": "NETWORK"}, {"attack_vector": "LOCAL"})
