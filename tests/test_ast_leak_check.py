"""Unit tests for tree-sitter C early-return heap-leak detector and regression classifier."""

from pathlib import Path

from streamguard.ast_leak_check import analyze_ast_regression, scan_c_source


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
    assert findings[0].confirmed is False


def test_still_catches_real_overflow_early_return_leak() -> None:
    """Negative test: ensure reduced false-positive rate preserves CVE-2021-32765 leak detection."""
    code = """
    #include <stdlib.h>
    void freeReplyObject(void *p);
    static void *createReplyObject(int t) { return calloc(1, 64); }
    void *createArrayObject(int t, size_t elements, size_t max_e) {
        void *r = createReplyObject(t);
        if (r == NULL)
            return NULL;
        if (elements > 0) {
            if (max_e < elements) return NULL;
        }
        return r;
    }
    """
    findings = scan_c_source(code, "hiredis.c")
    assert len(findings) == 1
    assert findings[0].function == "createArrayObject"
    assert findings[0].variable == "r"


def test_ignores_null_guard_and_else_null_check_and_freed_paths() -> None:
    code = """
    #include <stdlib.h>
    void freeReplyObject(void *p);
    void *make_array(size_t n, int mode) {
        void *r = calloc(1, 16);
        if (r != NULL) {
            if (n > 100) {
                freeReplyObject(r);
                return NULL;
            }
            return r;
        } else {
            return NULL;
        }
    }
    """
    assert scan_c_source(code, "clean.c") == []


def test_handles_goto_cleanup_label_and_flags_missing_cleanup_at_label() -> None:
    clean_goto = """
    #include <stdlib.h>
    void freeReplyObject(void *p);
    int parse_goto(int bad) {
        void *r = malloc(32);
        if (!r) return -1;
        if (bad)
            goto out;
        freeReplyObject(r);
        return 0;
    out:
        freeReplyObject(r);
        return -1;
    }
    """
    assert scan_c_source(clean_goto, "goto_clean.c") == []

    leaky_goto = """
    #include <stdlib.h>
    int parse_goto_bad(int bad) {
        void *r = malloc(32);
        if (!r) return -1;
        if (bad)
            goto out;
        free(r);
        return 0;
    out:
        return -1;
    }
    """
    findings = scan_c_source(leaky_goto, "goto_bad.c")
    assert len(findings) == 1
    assert findings[0].function == "parse_goto_bad"


def test_recognizes_wrapper_cleanup_and_if_else_branch_join() -> None:
    code = """
    #include <stdlib.h>
    static void safefree_wrap(void **ptr) {
        free(*ptr);
        *ptr = NULL;
    }
    int branch_free(int mode, int fail) {
        void *buf = malloc(64);
        if (!buf) return -1;
        if (mode) {
            safefree_wrap(&buf);
        } else {
            free(buf);
        }
        if (fail) return -1;
        return 0;
    }
    """
    assert scan_c_source(code, "wrapper_join.c") == []


def test_handles_chained_field_assignment_and_ifdef_static_globals() -> None:
    code = """
    #include <stdlib.h>
    struct Holder { void *slot; };
    #ifdef USE_STATIC
    static void *g_backend_cache = NULL;
    #endif
    int init_holders(struct Holder *h, int fail) {
        void *p = NULL;
        h->slot = p = calloc(1, 32);
        if (!p) return -1;
        if (fail) return -1;
        return 0;
    }
    int init_static(int fail) {
        g_backend_cache = calloc(1, 16);
        if (!g_backend_cache) return -1;
        if (fail) return -1;
        return 0;
    }
    """
    assert scan_c_source(code, "ownership.c") == []


def test_recognizes_callback_destructor_transfer_on_payload_arg() -> None:
    code = """
    #include <stdlib.h>
    void item_free(void *p);
    int queue_register(void *q, void *payload, void (*dtor)(void *));
    int enqueue_item(void *q, int later_err) {
        void *item = calloc(1, 24);
        if (!item) return -1;
        if (queue_register(q, item, item_free) != 0) {
            free(item);
            return -1;
        }
        if (later_err) return -1;
        return 0;
    }
    """
    assert scan_c_source(code, "cb.c") == []


def test_regression_classifier_distinguishes_preexisting_vs_new() -> None:
    base = """
    #include <stdlib.h>
    int unchanged_leaky(int bad) {
        void *oldp = malloc(16);
        if (!oldp) return -1;
        if (bad) return -1;
        free(oldp);
        return 0;
    }
    int modified_fn(int bad) {
        void *p = malloc(16);
        if (!p) return -1;
        free(p);
        return 0;
    }
    """
    patched = """
    #include <stdlib.h>
    int unchanged_leaky(int bad) {
        void *oldp = malloc(16);
        if (!oldp) return -1;
        if (bad) return -1;
        free(oldp);
        return 0;
    }
    int modified_fn(int bad) {
        void *p = malloc(16);
        if (!p) return -1;
        if (bad) return -1;
        free(p);
        return 0;
    }
    """
    res = analyze_ast_regression(base, patched, "mod.c")
    assert res["changed_functions"] == ["modified_fn"]
    assert len(res["new_regressions"]) == 1
    assert res["new_regressions"][0].function == "modified_fn"
    assert res["new_regressions"][0].status == "newly_introduced_regression"
    assert len(res["preexisting"]) == 1
    assert res["preexisting"][0].function == "unchanged_leaky"
    assert res["preexisting"][0].status == "existing_issue"


def test_oss_crs_manifest_validates_with_oss_crs_if_present() -> None:
    import sys

    oss_crs_root = Path(__file__).resolve().parents[2] / "oss-crs"
    if oss_crs_root.exists():
        sys.path.insert(0, str(oss_crs_root))
    try:
        from oss_crs.src.config.crs import CRSConfig  # type: ignore
    except ImportError:
        return
    cfg_text = (Path(__file__).resolve().parents[1] / "oss-crs" / "crs.yaml").read_text(encoding="utf-8")
    cfg = CRSConfig.from_yaml(cfg_text)
    assert cfg.name == "crs-streamguard"
    assert "default-build" in [b.name for b in cfg.target_build_phase.builds]
