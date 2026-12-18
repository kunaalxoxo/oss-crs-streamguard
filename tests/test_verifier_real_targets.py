"""Real-target patch verification tests using pinned C parser checkouts under SG_BENCH.

These tests skip explicitly when pinned upstream source trees (libexpat, hiredis,
nghttp2, picohttpparser) are not present under $SG_BENCH (default ~/sg-bench).
"""

from __future__ import annotations

import difflib
import os
import shutil
from pathlib import Path

import pytest

from streamguard.verifier import verify_patch_local

SG_BENCH = Path(os.environ.get("SG_BENCH", str(Path.home() / "sg-bench")))


def _write_diff(rel_path: str, old_text: str, new_text: str, out: Path) -> Path:
    diff = "".join(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
        )
    )
    out.write_text(diff, encoding="utf-8")
    return out


def test_real_libexpat_upstream_fix_accepted_and_flawed_patches_rejected(tmp_path: Path) -> None:
    exp248 = SG_BENCH / "expat-2.4.8"
    exp249 = SG_BENCH / "expat-2.4.9"
    rel = "expat/lib/xmlparse.c"
    if not (exp248 / rel).is_file() or not (exp249 / rel).is_file():
        pytest.skip(f"Pinned libexpat 2.4.8/2.4.9 not present under {SG_BENCH}")

    txt248 = (exp248 / rel).read_text(encoding="utf-8", errors="replace")
    txt249 = (exp249 / rel).read_text(encoding="utf-8", errors="replace")

    good_diff = _write_diff(rel, txt248, txt249, tmp_path / "expat_good.diff")
    r_good = verify_patch_local(base_src=exp248, patch_path=good_diff, target_kind="libexpat")
    assert r_good.verdict == "ACCEPT", r_good.summary

    bad_oneshot = txt248.replace(
        "    return doContent(parser, parser->m_parentParser ? 1 : 0, parser->m_encoding,\n"
        "                     s, end, nextPtr,\n"
        "                     (XML_Bool)! parser->m_parsingStatus.finalBuffer,\n"
        "                     XML_ACCOUNT_DIRECT);",
        "    enum XML_Error r = doContent(parser, parser->m_parentParser ? 1 : 0, parser->m_encoding,\n"
        "                     s, end, nextPtr,\n"
        "                     (XML_Bool)! parser->m_parsingStatus.finalBuffer,\n"
        "                     XML_ACCOUNT_DIRECT);\n"
        "    if (r == XML_ERROR_NONE && parser->m_parsingStatus.finalBuffer && (end - s) > 2000) {\n"
        "      if (! storeRawNames(parser)) return XML_ERROR_NO_MEMORY;\n"
        "    }\n"
        "    return r;",
        1,
    )
    bad_diff = _write_diff(rel, txt248, bad_oneshot, tmp_path / "expat_bad.diff")
    r_bad = verify_patch_local(base_src=exp248, patch_path=bad_diff, target_kind="libexpat")
    assert r_bad.verdict == "REJECT"
    assert any(d["schedule"] == "chunked_default_boundary" for d in r_bad.confirmed_defects)


def test_real_hiredis_overflow_leak_rejected_and_cleanup_fix_accepted(tmp_path: Path) -> None:
    hi102 = SG_BENCH / "hiredis-1.0.2"
    if not (hi102 / "hiredis.c").is_file() or not (hi102 / "read.c").is_file():
        pytest.skip(f"Pinned hiredis-1.0.2 not present under {SG_BENCH}")

    hi_c = (hi102 / "hiredis.c").read_text(encoding="utf-8", errors="replace")
    leak_line = "        if (SIZE_MAX / sizeof(redisReply*) < elements) return NULL;  /* Don't overflow */"
    fix_block = (
        "        if (SIZE_MAX / sizeof(redisReply*) < elements) {\n"
        "            freeReplyObject(r);\n"
        "            return NULL;  /* Don't overflow */\n"
        "        }"
    )

    unfixed_diff = _write_diff(
        "hiredis.c",
        hi_c,
        hi_c.replace("    r = createReplyObject(task->type);", "    /* still leaks */ r = createReplyObject(task->type);", 1),
        tmp_path / "hiredis_still_leaky.diff",
    )
    r_leak = verify_patch_local(base_src=hi102, patch_path=unfixed_diff, target_kind="hiredis")
    assert r_leak.verdict == "REJECT"
    assert any(d["defect_class"] == "leak_sanitizer" for d in r_leak.confirmed_defects)

    fix_diff = _write_diff("hiredis.c", hi_c, hi_c.replace(leak_line, fix_block, 1), tmp_path / "hiredis_fix.diff")
    r_fix = verify_patch_local(base_src=hi102, patch_path=fix_diff, target_kind="hiredis")
    assert r_fix.verdict == "ACCEPT", r_fix.summary


def test_real_nghttp2_baseline_and_synthetic_over_reject(tmp_path: Path) -> None:
    ng = SG_BENCH / "nghttp2-1.54.0"
    rel = "lib/nghttp2_session.c"
    if not (ng / rel).is_file():
        pytest.skip(f"Pinned nghttp2-1.54.0 not present under {SG_BENCH}")

    sess_c = (ng / rel).read_text(encoding="utf-8", errors="replace")
    anchor = "  if (in == NULL) {\n    assert(inlen == 0);\n    in = static_in;\n  }"
    clean_diff = _write_diff(rel, sess_c, sess_c.replace(anchor, anchor + "\n  (void)0;", 1), tmp_path / "ng_clean.diff")
    r_clean = verify_patch_local(base_src=ng, patch_path=clean_diff, target_kind="nghttp2")
    assert r_clean.verdict == "ACCEPT", r_clean.summary

    over_diff = _write_diff(
        rel,
        sess_c,
        sess_c.replace(anchor, "  if (inlen == 1) { return NGHTTP2_ERR_PROTO; }\n" + anchor, 1),
        tmp_path / "ng_over.diff",
    )
    r_over = verify_patch_local(base_src=ng, patch_path=over_diff, target_kind="nghttp2")
    assert r_over.verdict == "REJECT"
    assert any(d["defect_class"] == "semantic_over_reject" for d in r_over.confirmed_defects)


def test_real_picohttpparser_baseline_and_over_reject(tmp_path: Path) -> None:
    pico = SG_BENCH / "picohttpparser"
    if not (pico / "picohttpparser.c").is_file():
        pytest.skip(f"Pinned picohttpparser not present under {SG_BENCH}")

    txt = (pico / "picohttpparser.c").read_text(encoding="utf-8", errors="replace")
    anchor = "    size_t dst = 0, src = 0, bufsz = *_bufsz;\n    ssize_t ret = -2; /* incomplete */"
    clean_diff = _write_diff("picohttpparser.c", txt, txt.replace(anchor, anchor + "\n    (void)dst;", 1), tmp_path / "pico_clean.diff")
    r_clean = verify_patch_local(base_src=pico, patch_path=clean_diff, target_kind="picohttpparser")
    assert r_clean.verdict == "ACCEPT", r_clean.summary

    # Also test copied tree inside tmp_path so auto-detection (target_kind=None) works cleanly
    pico_copy = tmp_path / "pico_copy"
    shutil.copytree(pico, pico_copy, ignore=shutil.ignore_patterns(".git"))
    bad_diff = _write_diff("picohttpparser.c", txt, txt.replace(anchor, anchor + "\n    if (bufsz < 16) return -1;", 1), tmp_path / "pico_bad.diff")
    r_bad = verify_patch_local(base_src=pico_copy, patch_path=bad_diff, target_kind=None)
    assert r_bad.verdict == "REJECT"
