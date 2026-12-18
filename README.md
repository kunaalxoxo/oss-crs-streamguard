# crs-streamguard

**Stream-boundary fuzzing and cleanup-complete patch verification CRS for incremental C parsers.**

Designed for [OSS-CRS](https://github.com/ossf/oss-crs) (`bug-finding` + `bug-fixing`).

## Motivation

1. **Single-buffer fuzzing blindness:** Standard OSS-Fuzz harnesses feed inputs in one contiguous buffer (`isFinal = 1`), leaving incremental chunk-boundary state transitions (`memmove` refill offsets, suspend/resume handlers, and mid-stream error cleanup) untested.
2. **Plausible-wrong AI patches on streaming C code:** Single-PoV patch gates accept fixes that only guard full-buffer inputs, leak partially allocated state on early error returns, or reject valid fragmented streams.

## Components

- `streamguard/c_harness/streamguard_chunk.h`: Reusable C multi-schedule chunk driver (`oneshot`, `1byte`, `2byte`, `3byte`, `delim`, `abort_half`).
- `streamguard/ast_leak_check.py`: `tree-sitter-c` AST analyzer detecting newly introduced early-return heap leaks (tracking wrapper allocators, `NULL` guards, cleanup calls, and ownership escapes).
- `streamguard/verifier.py`: 3-stage deterministic patch verifier (AST diff leak check -> ASan+LSan+UBSan chunked/abort replay -> differential chunk equivalence).
- `streamguard/bench_real.py`: Reproducible benchmark across pinned `libexpat` (`2.4.8`/`2.4.9`), `hiredis` (`1.0.0`/`1.0.2`), and `picohttpparser`.
- `oss-crs/`: `CRSConfig`-validated manifest (`oss-crs/crs.yaml`), `build.hcl`, Dockerfiles, and `libCRS` runner.

## Quick Verification

```bash
# Build runtime image (with libCRS build context from oss-crs/libCRS)
docker build -f oss-crs/streamguard.Dockerfile --build-context libcrs=../oss-crs/libCRS -t crs-streamguard:latest .

# Run test suite inside container or locally
docker run --rm crs-streamguard:latest pytest /opt/streamguard/tests -v
pytest tests/ -v
python -m streamguard.bench_real
```
