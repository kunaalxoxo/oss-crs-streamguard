"""Unit tests for tree-sitter C early-return heap-leak detector."""

from pathlib import Path

from streamguard.ast_leak_check import scan_c_source


def test_detects_early_return_leak_on_wrapper_allocator() -> None:
    code = """
    #include <stdlib.h>
    static void *alloc_obj(void) {
        void *p = calloc(1, 16);
        return p;
    }
    void *make_array(size_t n) {
        void *r = alloc_obj();
        if (r == NULL)
            return NULL;
        if (n > 100)
            return NULL;
        return r;
    }
    """
    findings = scan_c_source(code, "sample.c")
    assert len(findings) == 1
    assert findings[0].function == "make_array"
    assert findings[0].variable == "r"
    assert findings[0].allocator == "alloc_obj"


def test_ignores_null_guard_and_freed_paths() -> None:
    code = """
    #include <stdlib.h>
    void freeReplyObject(void *p);
    void *make_array(size_t n) {
        void *r = calloc(1, 16);
        if (r == NULL)
            return NULL;
        if (n > 100) {
            freeReplyObject(r);
            return NULL;
        }
        return r;
    }
    """
    assert scan_c_source(code, "clean.c") == []


def test_ignores_labeled_cleanup_before_return() -> None:
    code = """
    #include <stdlib.h>
    void freeReplyObject(void *p);
    void *make_item(int fail) {
        void *r = malloc(32);
        if (!r) return NULL;
        if (fail) {
            freeReplyObject(r);
            return NULL;
        }
        return r;
    oom:
        freeReplyObject(r);
        return NULL;
    }
    """
    assert scan_c_source(code, "labeled.c") == []


def test_oss_crs_manifest_validates_with_oss_crs_if_present() -> None:
    import sys

    oss_crs_root = Path(__file__).resolve().parents[2] / "oss-crs"
    if not oss_crs_root.exists():
        return
    sys.path.insert(0, str(oss_crs_root))
    try:
        from oss_crs.src.config.crs import CRSConfig  # type: ignore
    except ImportError:
        return
    cfg_text = (Path(__file__).resolve().parents[1] / "oss-crs" / "crs.yaml").read_text(encoding="utf-8")
    cfg = CRSConfig.from_yaml(cfg_text)
    assert cfg.name == "crs-streamguard"
