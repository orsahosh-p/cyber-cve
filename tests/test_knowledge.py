import pytest

from engine.knowledge import Knowledge, name_key


@pytest.fixture(scope="module")
def knowledge():
    return Knowledge()


def test_knowledge_files_are_loaded(knowledge):
    assert knowledge.reference
    assert knowledge.products
    assert knowledge.cwe_names["CWE-79"].startswith("Improper Neutralization")


def test_prompts_include_cwe_reference(knowledge):
    assert set(knowledge.prompts) == {"short", "detailed"}
    assert "CWE-79" in knowledge.prompts["detailed"]


def test_name_key():
    assert name_key("Linux-Kernel") == name_key("linux_kernel") == "linuxkernel"


@pytest.mark.parametrize("product, expected", [
    ("linux-kernel", "linux_kernel"),
    ("linux kernel", "linux_kernel"),
    ("Linux_Kernel", "linux_kernel"),
])
def test_product_written_differently_is_normalized(knowledge, product, expected):
    result = knowledge.normalize_products([{"vendor": "linux", "product": product, "version_end": None}], "")

    assert result[0]["product"] == expected


def test_unknown_product_is_kept(knowledge):
    item = {"vendor": "nobody", "product": "made_up_tool_xyz", "version_end": "1.0"}

    assert knowledge.normalize_products([item], "made up tool xyz") == [item]


def test_duplicates_are_removed(knowledge):
    item = {"vendor": "linux", "product": "linux_kernel", "version_end": None}
    other = {"vendor": "linux", "product": "linux-kernel", "version_end": None}

    assert knowledge.normalize_products([item, other], "") == [item]
