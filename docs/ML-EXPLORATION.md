# ML Detection Layer — Exploration (Smadav-AI equivalent)

Status: exploration only, no code yet. 22 Dec 2026.

Goal: a small static-ML classifier as an extra verdict layer for unknown
unsigned PE files — the same role Smadav-AI plays (predict new malware
without signature updates), without breaking JagaPC rules: local-only,
no uploads, honest verdicts, small installer, low idle RAM.

## TL;DR recommendation

Use **EMBER2024 pretrained LightGBM models** (Apache-2.0) with a
**pure-Rust feature extractor** reimplementing EMBER feature v3, and
**pure-Rust GBDT inference** (parse LightGBM text model, walk trees —
~200 lines, no ONNX runtime). Ship ML as **caution-only** at first:
high score on an unsigned unknown PE raises/strengthens Hati-hati with
plain copy; it never quarantines alone and never overrides a valid
publisher. Effort: extractor is the real work (1–2 weeks part-time),
inference is trivial, training is free (pretrained).

## Datasets compared

| | EMBER2018 | EMBER2024 | SOREL-20M |
|---|---|---|---|
| Samples | 1.0M PE | 3.2M, 6 formats (Win32 1.92M, Win64 641k, .NET 321k, APK/ELF/PDF) | ~20M PE |
| Collected | ≤2018 | Sep 2023–Dec 2024, weekly quotas, temporal split | ≤2020 |
| Features | v2, 2,381 dims, LIEF-based | v3, 2,568 dims, pefile-based ("thrember") | EMBER v2 |
| License | MIT (code); dataset openly released by Elastic | Apache-2.0 (repo + HF dataset) | Apache-2.0 (code); data public S3 |
| Download size | ~2 GB class tarball | Win32 train 23.7 GB, Win64 train 12.9 GB, .NET 1.8 GB (+test) | ~8 TB total; LightGBM features alone 172 GB; baseline retrain ~78 GB, ~175 GB RAM |
| Pretrained models | LightGBM baseline in repo | **14 benchmark LightGBM classifiers on HuggingFace** | LightGBM + FFNN baselines (5 seeds, ~1 GB each) |
| Baseline quality | AUC 0.993, TPR 80% @ FPR 0.1% (harder split by design) | AUC 0.9949, TPR 94.5% @ FPR 1%; challenge set (initially undetected malware) PR AUC 0.57 — honest difficulty | Production-scale, but 2020 vintage |

Verdict: **EMBER2024 wins** — newest data (2023–24), temporal test
split, challenge set for evasive malware, Apache-2.0, pretrained
models downloadable, feature extractor is pefile-based Python we can
port feature-by-feature. SOREL is too big to retrain here and older;
EMBER2018 is stale (2018 malware vs 2026 threats).

## Pretrained models

- EMBER2024: `thrember.download_models()` fetches 14 LightGBM
  classifiers (per-format + all-files). We need Win32 + Win64 (+.NET
  optional). Model file = LightGBM text format, typically
  500 trees × 64 leaves ≈ 1–5 MB each. Two models ≈ installer +2–10 MB
  — acceptable, or ship via sigpack-style signed download to keep
  installer lean and allow model updates without app release.
  **Recommended: model rides the signed sigpack channel** (already
  ed25519-verified), versioned with the pack.
- SOREL baselines exist but EMBER-v2 features + 2020 data; skip.
- Training our own later is possible on EMBER2024 subsets, but
  pretrained first: zero training cost, published metrics.

## Rust inference options

| Option | Size cost | Notes |
|---|---|---|
| **Custom GBDT walker** | ~0 (200 LOC) | Parse LightGBM text model once, walk trees per file. Deterministic, no deps, full control. Inference = 500 trees × ~6 comparisons = microseconds. **Recommended.** |
| `bosk` crate | small | Pure-Rust LightGBM text parser, bit-for-bit parity claimed, MIT/Apache. Young (0.1.0) — audit before trusting; custom walker is not much bigger. |
| `ort` (ONNX Runtime) | +10–20 MB native lib | Overkill for trees; hurts installer size goal. |
| `tract` | medium | Pure-Rust ONNX; tree ensembles via TreeEnsemble op support is spotty. |
| `smartcore` / `linfa` | small | Training-oriented, no LightGBM import; would force retraining in Rust. |
| `lightgbm` FFI crate | native lib | C++ dependency, GPL-clean (MIT) but build/packaging pain on Windows CI. |

Latency budget: feature extraction dominates (PE parse + histograms
over ≤16 MB buffer we already read single-pass for hash+YARA) —
estimated 1–5 ms/file; tree walk negligible. Published EMBER2024
inference ~2.3 ms/sample on pre-extracted features; ours similar.

## The real work: feature extractor parity

The model is only valid if our Rust extractor produces **the same
2,568-dim vector** as thrember (pefile) for the same file. Feature
groups: general file info, byte histogram (256), byte-entropy
histogram (256), strings (~80), DOS/COFF/optional header, sections,
imports/exports (hashed), data directories, Rich header, Authenticode
+ parse-warning flags (88).

Plan:
1. Port group by group from thrember source (Apache-2.0, attribution
   in Credits).
2. Golden tests: generate vectors with thrember for a fixture corpus
   (clean installers, EICAR-adjacent synthetics, Sir's Utility folder
   hashes only), assert Rust output matches within float tolerance.
3. Malformed PE handling must match pefile's leniency — parse
   warnings are features, not errors. Fuzz the extractor (attacker-
   controlled input) before shipping.

Reduced-feature shortcut (own ~100 features + train own model) was
considered and rejected for v1: needs training data pipeline + labels
we don't have, and loses published-model quality. Parity port is
mechanical work with a clear test oracle.

## Training feasibility on this VM

Not needed for v1 (pretrained). For later retraining/fine-tuning:
VM has 4 vCPU, ~8 GB RAM total with <1 GB reliably free, 91 GB disk.
EMBER2024 Win64 train alone is 12.9 GB features; LightGBM training
on 520k×2,568 float32 ≈ 5.3 GB matrix — borderline/OOM here.
**Train in GitHub Actions instead** (16 GB RAM runners, free for
public repo): download subset, train, publish model as signed asset.
Same pattern as sigpack pipeline. Local VM only for extractor dev +
golden tests.

## False-positive mitigation (the Smadav lesson)

Smadav lowered AI sensitivity in Rev 15.7 after false alarms. Our
guards, in order:
1. **Valid Authenticode publisher → ML never flags** (existing
   known-publisher path). Most legit software exits here.
2. **Caution-only**: ML alone produces Hati-hati with score-banded
   copy ("program asing ini mirip pola virus — skor kemiripan
   tinggi"), never Berbahaya, never auto-quarantine. Danger still
   requires hash/YARA/rules/engine.
3. **High threshold**: operate at FPR ≈0.1% point, not the F1 point.
   On EMBER2024 that still catches the large majority of malware;
   the rest is what hash pack + engine are for.
4. **Trust button already exists** — one click whitelists by hash;
   trust-all per group too.
5. **Score in scan log + diagnostics** so beta FP reports carry the
   number; threshold tunable via sigpack manifest without app update.
6. **Indonesian-software corpus test** before enabling: Sir's
   Downloads/Utility folders + common local apps (IBS tools, etc.)
   must score below threshold unsigned. This is the real exam —
   EMBER benign set underrepresents local Indonesian software.
7. Kill switch in Settings ("Deteksi pola AI") default on only after
   beta FP rate is known; shadow mode first release (score logged,
   no UI) to measure on real PCs.

## Integration design

- New module `src-tauri/src/ml.rs`: model load (from sigpack dir,
  ed25519-verified with pack), `score_pe(&[u8]) -> Option<f32>`.
- Scanner: in the existing single-pass per-file eval, after hash +
  YARA + publisher. Only for PE files (MZ header) ≤16 MB, unsigned or
  broken-signature, not trusted, not cache-clean. Cache stores score
  with verdict; pack/model version invalidates.
- Verdict mapping: score ≥ T_high → caution `reason.mlSuspicious`
  (grouped like unknown_executable, replaces generic unknown row —
  more informative); T_mid ≤ score < T_high → stays generic unknown
  caution with score in log only. Below → unchanged.
- Download watcher + CLI scan get it free via shared scanner core;
  MangCopy gate inherits caution behavior (ask once per session).
- Audit log records score + model version on ML-caution.
- Credits: EMBER2024/thrember Apache-2.0 attribution in-app + README.
- i18n: 2–3 new keys id/en, plain copy, no "AI" hype wording —
  "deteksi pola" / "pattern detection".

## Effort estimate

| Piece | Effort |
|---|---|
| Extractor port + golden tests | 1–2 weeks part-time (largest) |
| GBDT walker + model loading via sigpack | 2–3 days |
| Scanner integration + copy + settings toggle | 2–3 days |
| FP corpus testing + threshold tuning | 3–5 days + beta shadow period |
| Fuzzing extractor | 1–2 days |
| **Total to shadow mode** | **~2–3 weeks part-time** |

## Risks / open questions

- Parity bugs silently degrade accuracy → golden tests are mandatory,
  plus score-distribution comparison vs thrember on fixture corpus.
- Model drift: 2024 model vs 2027 malware; sigpack-channel model
  updates + eventual retrain in CI mitigate.
- Installer/pack size: two models 2–10 MB in sigpack download
  (currently ~9 MB) — acceptable, note in update copy.
- .NET assemblies: separate model; defer, Win32+Win64 first.
- License check before commercial release: Apache-2.0 allows
  commercial use with attribution — cleaner than ClamAV DB terms.
</content:parameter>
</atem:invoke>
</atem:function_calls>