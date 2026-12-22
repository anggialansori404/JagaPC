//! ML shadow layer (Phase A/B): pure-Rust LightGBM text-model parser
//! and GBDT walker for the EMBER2024 pretrained Win32/Win64 binary
//! classifiers (Apache-2.0, see Credits). No ONNX runtime, no native
//! LightGBM — parse the text model once, walk trees per file.
//!
//! The EMBER2024 models contain categorical splits (hashed
//! import/export features), so the walker implements LightGBM's
//! categorical bitset decision as well as numeric splits, with
//! the same missing-value semantics as LightGBM's tree.h.
//!
//! Shadow mode only: scores are recorded in the audit/scan log and
//! diagnostics. They never change a verdict, never flag a file, and
//! never reach the UI as a finding (see scanner::MlShadowScore,
//! which is serde-skipped out of ScanReport).
//!
//! Models ride the signed signature-pack channel: build_sigpack.py
//! fetches EMBER2024_Win32.model / EMBER2024_Win64.model, the pack
//! manifest carries their SHA-256 + size (authenticated by the
//! manifest's ed25519 signature), and sigpack.rs verifies + stores
//! them next to hashes.bin. Feature extraction is crate::ml_features
//! (EMBER feature v3, 2,568 dims).

use crate::scanner::{MlScore, ShadowScorer};
use std::fs;
use std::io;
use std::path::Path;

/// Feature-vector width the EMBER2024 models expect (feature v3).
pub const FEATURE_COUNT: usize = 2568;
/// Shadow scoring size cap: PE files larger than this are not scored
/// (matches the YARA single-pass buffer cap in the scanner).
pub const ML_MAX_BYTES: u64 = 16 * 1024 * 1024;

pub const WIN32_MODEL_FILE: &str = "EMBER2024_Win32.model";
pub const WIN64_MODEL_FILE: &str = "EMBER2024_Win64.model";

// LightGBM decision_type bit flags (include/LightGBM/tree.h):
// bit 0 = categorical split, bit 1 = missing values go left,
// bits 2..3 = missing type (0 none, 1 zero, 2 NaN).
const DECISION_CATEGORICAL: i64 = 1;
const DECISION_DEFAULT_LEFT: i64 = 2;

#[derive(Debug, Clone)]
struct Tree {
    split_feature: Vec<usize>,
    threshold: Vec<f64>,
    decision_type: Vec<i64>,
    left_child: Vec<i64>,
    right_child: Vec<i64>,
    leaf_value: Vec<f64>,
    /// Categorical splits: cat_boundaries[i]..[i+1] slices
    /// cat_threshold (u32 bitset words); a categorical node's
    /// threshold holds its cat index i.
    cat_boundaries: Vec<usize>,
    cat_threshold: Vec<u32>,
}

impl Tree {
    fn predict(&self, features: &[f32]) -> f64 {
        if self.leaf_value.len() == 1 {
            return self.leaf_value[0];
        }
        // Child encoding: >= 0 is an internal node index,
        // < 0 is leaf index ~child (i.e. -child - 1).
        let mut node: i64 = 0;
        // A valid tree reaches a leaf in at most num_leaves steps;
        // the bound also stops a corrupt cyclic model from looping.
        for _ in 0..=self.leaf_value.len() {
            if node < 0 {
                return self.leaf_value[(-node - 1) as usize];
            }
            let n = node as usize;
            let fval = features
                .get(self.split_feature[n])
                .copied()
                .unwrap_or(0.0) as f64;
            let decision = self.decision_type[n];
            let go_left = if decision & DECISION_CATEGORICAL != 0 {
                self.categorical_decision(fval, n)
            } else {
                self.numerical_decision(fval, n, decision)
            };
            node = if go_left {
                self.left_child[n]
            } else {
                self.right_child[n]
            };
        }
        0.0
    }

    /// LightGBM NumericalDecision: NaN reads as 0 unless the split
    /// treats NaN as missing; missing (zero/NaN per missing_type)
    /// follows the default-left flag; otherwise fval <= threshold.
    fn numerical_decision(&self, fval: f64, node: usize, decision: i64) -> bool {
        let missing_type = (decision >> 2) & 0b11;
        let fval = if fval.is_nan() && missing_type != 2 {
            0.0
        } else {
            fval
        };
        // LightGBM IsZero: |fval| <= 1e-35.
        let is_missing = (missing_type == 1 && fval.abs() <= 1e-35)
            || (missing_type == 2 && fval.is_nan());
        if is_missing {
            decision & DECISION_DEFAULT_LEFT != 0
        } else {
            fval <= self.threshold[node]
        }
    }

    /// LightGBM CategoricalDecision: NaN/negative go right; the
    /// integer category goes left iff its bit is set in this
    /// split's cat_threshold bitset.
    fn categorical_decision(&self, fval: f64, node: usize) -> bool {
        if fval.is_nan() || fval < 0.0 {
            return false;
        }
        let cat_idx = self.threshold[node] as usize;
        let (Some(&start), Some(&end)) = (
            self.cat_boundaries.get(cat_idx),
            self.cat_boundaries.get(cat_idx + 1),
        ) else {
            return false;
        };
        let category = fval as usize;
        let word = start + category / 32;
        if word >= end {
            return false;
        }
        match self.cat_threshold.get(word) {
            Some(bits) => (bits >> (category % 32)) & 1 == 1,
            None => false,
        }
    }
}

/// One parsed LightGBM binary-classification model.
#[derive(Debug, Clone)]
pub struct LightGbmModel {
    trees: Vec<Tree>,
    /// Sigmoid slope from `objective=binary sigmoid:<k>` (default 1).
    sigmoid: f64,
    #[allow(dead_code)] // kept for diagnostics/tests
    max_feature_idx: usize,
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn parse_list<T: std::str::FromStr>(value: &str, what: &str) -> io::Result<Vec<T>> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    value
        .split_whitespace()
        .map(|tok| {
            tok.parse::<T>()
                .map_err(|_| bad(format!("model: bad {what} value {tok:?}")))
        })
        .collect()
}

impl LightGbmModel {
    /// Parse a LightGBM text model (`Booster.save_model` output).
    /// Only single-class binary models are accepted (numeric +
    /// categorical splits); linear trees are rejected rather than
    /// silently mis-scored.
    pub fn parse(text: &str) -> io::Result<Self> {
        let mut sigmoid = 1.0f64;
        let mut max_feature_idx = 0usize;
        let mut trees: Vec<Tree> = Vec::new();
        // Current tree's key=value fields, flushed on the next
        // `Tree=` header or `end of trees`.
        let mut fields: Vec<(String, String)> = Vec::new();
        let mut in_trees = false;

        let flush = |fields: &mut Vec<(String, String)>, trees: &mut Vec<Tree>| -> io::Result<()> {
            if fields.is_empty() {
                return Ok(());
            }
            trees.push(build_tree(fields)?);
            fields.clear();
            Ok(())
        };

        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if line == "end of trees" {
                flush(&mut fields, &mut trees)?;
                break;
            }
            if let Some(rest) = line.strip_prefix("Tree=") {
                flush(&mut fields, &mut trees)?;
                in_trees = true;
                let _ = rest;
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue; // "tree", "feature_importances:", "[...]" etc.
            };
            let (key, value) = (key.trim(), value.trim());
            if in_trees {
                fields.push((key.to_string(), value.to_string()));
                continue;
            }
            match key {
                "num_class" | "num_tree_per_iteration" => {
                    let n: i64 = value
                        .parse()
                        .map_err(|_| bad(format!("model: bad {key}")))?;
                    if n != 1 {
                        return Err(bad(format!(
                            "model: only binary single-tree models supported ({key}={n})"
                        )));
                    }
                }
                "max_feature_idx" => {
                    max_feature_idx = value
                        .parse()
                        .map_err(|_| bad("model: bad max_feature_idx"))?;
                }
                "objective" => {
                    // e.g. "binary sigmoid:1"
                    let mut parts = value.split_whitespace();
                    let kind = parts.next().unwrap_or("");
                    if kind != "binary" {
                        return Err(bad(format!(
                            "model: only binary objective supported ({value:?})"
                        )));
                    }
                    for part in parts {
                        if let Some(k) = part.strip_prefix("sigmoid:") {
                            sigmoid = k
                                .parse()
                                .map_err(|_| bad("model: bad sigmoid parameter"))?;
                        }
                    }
                }
                _ => {}
            }
        }
        flush(&mut fields, &mut trees)?;
        if trees.is_empty() {
            return Err(bad("model: no trees"));
        }
        if sigmoid <= 0.0 || !sigmoid.is_finite() {
            return Err(bad("model: sigmoid must be positive"));
        }
        Ok(Self {
            trees,
            sigmoid,
            max_feature_idx,
        })
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        Self::parse(&fs::read_to_string(path)?)
    }

    #[allow(dead_code)] // diagnostics/tests
    pub fn tree_count(&self) -> usize {
        self.trees.len()
    }

    #[allow(dead_code)] // diagnostics/tests
    pub fn max_feature_idx(&self) -> usize {
        self.max_feature_idx
    }

    /// Raw log-odds: sum of leaf values (shrinkage is already baked
    /// into the stored leaf values by LightGBM).
    pub fn predict_raw(&self, features: &[f32]) -> f64 {
        self.trees.iter().map(|t| t.predict(features)).sum()
    }

    /// Probability in (0, 1) via the binary objective's sigmoid.
    pub fn predict_proba(&self, features: &[f32]) -> f32 {
        let raw = self.predict_raw(features) * self.sigmoid;
        // Numerically stable logistic.
        let p = if raw >= 0.0 {
            1.0 / (1.0 + (-raw).exp())
        } else {
            let e = raw.exp();
            e / (1.0 + e)
        };
        p as f32
    }
}

fn build_tree(fields: &[(String, String)]) -> io::Result<Tree> {
    let get = |key: &str| -> Option<&str> {
        fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    let num_leaves: usize = get("num_leaves")
        .ok_or_else(|| bad("model tree: missing num_leaves"))?
        .parse()
        .map_err(|_| bad("model tree: bad num_leaves"))?;
    if num_leaves == 0 {
        return Err(bad("model tree: num_leaves is 0"));
    }
    if get("is_linear").is_some_and(|v| v != "0") {
        return Err(bad("model tree: linear trees not supported"));
    }
    let num_cat: usize = match get("num_cat") {
        Some(v) => v.parse().map_err(|_| bad("model tree: bad num_cat"))?,
        None => 0,
    };
    let leaf_value: Vec<f64> = parse_list(
        get("leaf_value").ok_or_else(|| bad("model tree: missing leaf_value"))?,
        "leaf_value",
    )?;
    if leaf_value.len() != num_leaves {
        return Err(bad("model tree: leaf_value length != num_leaves"));
    }
    if leaf_value.iter().any(|v| !v.is_finite()) {
        return Err(bad("model tree: non-finite leaf_value"));
    }
    if num_leaves == 1 {
        return Ok(Tree {
            split_feature: Vec::new(),
            threshold: Vec::new(),
            decision_type: Vec::new(),
            left_child: Vec::new(),
            right_child: Vec::new(),
            leaf_value,
            cat_boundaries: Vec::new(),
            cat_threshold: Vec::new(),
        });
    }
    let internal = num_leaves - 1;
    let split_feature: Vec<usize> = parse_list(
        get("split_feature").ok_or_else(|| bad("model tree: missing split_feature"))?,
        "split_feature",
    )?;
    let threshold: Vec<f64> = parse_list(
        get("threshold").ok_or_else(|| bad("model tree: missing threshold"))?,
        "threshold",
    )?;
    let decision_type: Vec<i64> = match get("decision_type") {
        Some(v) => parse_list(v, "decision_type")?,
        None => vec![0; internal],
    };
    let left_child: Vec<i64> = parse_list(
        get("left_child").ok_or_else(|| bad("model tree: missing left_child"))?,
        "left_child",
    )?;
    let right_child: Vec<i64> = parse_list(
        get("right_child").ok_or_else(|| bad("model tree: missing right_child"))?,
        "right_child",
    )?;
    for (name, len) in [
        ("split_feature", split_feature.len()),
        ("threshold", threshold.len()),
        ("decision_type", decision_type.len()),
        ("left_child", left_child.len()),
        ("right_child", right_child.len()),
    ] {
        if len != internal {
            return Err(bad(format!(
                "model tree: {name} length {len} != num_leaves-1 {internal}"
            )));
        }
    }
    // Categorical split tables (present iff num_cat > 0).
    let (cat_boundaries, cat_threshold) = if num_cat > 0 {
        let boundaries: Vec<usize> = parse_list(
            get("cat_boundaries")
                .ok_or_else(|| bad("model tree: missing cat_boundaries"))?,
            "cat_boundaries",
        )?;
        let threshold_words: Vec<u32> = parse_list(
            get("cat_threshold").ok_or_else(|| bad("model tree: missing cat_threshold"))?,
            "cat_threshold",
        )?;
        if boundaries.len() != num_cat + 1
            || boundaries.windows(2).any(|w| w[0] > w[1])
            || boundaries.last().is_some_and(|&last| last > threshold_words.len())
        {
            return Err(bad("model tree: bad cat_boundaries"));
        }
        (boundaries, threshold_words)
    } else {
        (Vec::new(), Vec::new())
    };
    // Every categorical node's threshold must name a real cat split.
    for (node, decision) in decision_type.iter().enumerate() {
        if decision & DECISION_CATEGORICAL != 0 {
            let cat_idx = threshold[node];
            if cat_idx < 0.0 || cat_idx as usize >= num_cat {
                return Err(bad("model tree: categorical index out of range"));
            }
        }
    }
    if threshold.iter().any(|v| v.is_nan()) {
        return Err(bad("model tree: NaN threshold"));
    }
    // Child pointers must land inside this tree (internal node or
    // leaf), so predict() can index without panicking on a corrupt
    // or tampered model file.
    for child in left_child.iter().chain(right_child.iter()) {
        let ok = if *child >= 0 {
            (*child as usize) < internal
        } else {
            (-*child - 1) >= 0 && ((-*child - 1) as usize) < num_leaves
        };
        if !ok {
            return Err(bad("model tree: child pointer out of range"));
        }
    }
    Ok(Tree {
        split_feature,
        threshold,
        decision_type,
        left_child,
        right_child,
        leaf_value,
        cat_boundaries,
        cat_threshold,
    })
}

/// Which EMBER2024 model a PE file belongs to, by COFF machine type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeKind {
    Win32,
    Win64,
}

impl PeKind {
    pub fn model_name(self) -> &'static str {
        match self {
            PeKind::Win32 => "EMBER2024_Win32",
            PeKind::Win64 => "EMBER2024_Win64",
        }
    }
}

/// Classify a PE image by its COFF machine field. None for non-PE
/// data and for machine types we ship no model for (ARM, IA64, ...).
pub fn pe_kind(data: &[u8]) -> Option<PeKind> {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes(data[0x3c..0x40].try_into().ok()?) as usize;
    // PE signature (4) + COFF header start: machine is the first u16.
    if pe_off.checked_add(6)? > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let machine = u16::from_le_bytes(data[pe_off + 4..pe_off + 6].try_into().ok()?);
    match machine {
        0x014c => Some(PeKind::Win32), // IMAGE_FILE_MACHINE_I386
        0x8664 => Some(PeKind::Win64), // IMAGE_FILE_MACHINE_AMD64
        _ => None,
    }
}

/// The two EMBER2024 models as loaded from the signature-pack dir.
/// Either may be absent (old pack, failed model download, corrupt
/// file) — scoring then simply returns None for that kind.
#[derive(Debug, Clone, Default)]
pub struct MlModels {
    pub win32: Option<LightGbmModel>,
    pub win64: Option<LightGbmModel>,
}

impl MlModels {
    /// Load from the installed signature pack, but only model
    /// files that verify against the pack manifest (size + SHA-256;
    /// the manifest itself is ed25519-signed). A tampered or
    /// missing model file is treated as absent.
    pub fn load_verified(data_dir: &Path, manifest: &crate::sigpack::PackManifest) -> Self {
        let dir = crate::sigpack::pack_dir(data_dir);
        let verified: Vec<String> = crate::sigpack::verified_ml_models(data_dir, manifest)
            .into_iter()
            .map(|e| e.file)
            .collect();
        let load = |file: &str| {
            verified
                .iter()
                .any(|f| f == file)
                .then(|| LightGbmModel::load(&dir.join(file)).ok())
                .flatten()
        };
        Self {
            win32: load(WIN32_MODEL_FILE),
            win64: load(WIN64_MODEL_FILE),
        }
    }

    pub fn any_loaded(&self) -> bool {
        self.win32.is_some() || self.win64.is_some()
    }

    /// Names of the models currently loaded (diagnostics).
    pub fn loaded_names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.win32.is_some() {
            out.push(PeKind::Win32.model_name());
        }
        if self.win64.is_some() {
            out.push(PeKind::Win64.model_name());
        }
        out
    }

    fn model_for(&self, kind: PeKind) -> Option<&LightGbmModel> {
        match kind {
            PeKind::Win32 => self.win32.as_ref(),
            PeKind::Win64 => self.win64.as_ref(),
        }
    }

    /// Shadow-score one PE image. Chooses the Win32/Win64 model by
    /// COFF machine type, extracts EMBER v3 features, and returns
    /// the malware probability. None when the data is not a
    /// Win32/Win64 PE, exceeds the size cap, or no model is loaded.
    pub fn score_pe(&self, data: &[u8]) -> Option<MlScore> {
        if data.len() as u64 > ML_MAX_BYTES {
            return None;
        }
        let kind = pe_kind(data)?;
        let model = self.model_for(kind)?;
        let features = crate::ml_features::extract_pe_features(data);
        if features.len() != FEATURE_COUNT {
            return None;
        }
        Some(MlScore {
            score: model.predict_proba(&features),
            model: kind.model_name(),
        })
    }
}

impl ShadowScorer for std::sync::Arc<MlModels> {
    fn enabled(&self) -> bool {
        self.any_loaded()
    }
    fn score_pe(&self, data: &[u8]) -> Option<MlScore> {
        MlModels::score_pe(self, data)
    }
}

impl ShadowScorer for MlModels {
    fn enabled(&self) -> bool {
        self.any_loaded()
    }
    fn score_pe(&self, data: &[u8]) -> Option<MlScore> {
        MlModels::score_pe(self, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tiny synthetic LightGBM binary model: two trees.
    /// Tree 0: f0 <= 0.5 -> leaf -1.0, else leaf 2.0
    ///         (decision_type 6 = default-left + missing-is-zero,
    ///          so f0 == 0.0 counts as missing and goes left)
    /// Tree 1: constant leaf 0.25 (boost_from_average style)
    /// Raw = leaf0 + 0.25; probability = sigmoid(raw).
    const TINY_MODEL: &str = "\
tree
version=v4
num_class=1
num_tree_per_iteration=1
label_index=0
max_feature_idx=2567
objective=binary sigmoid:1
feature_names=Column_0 Column_1
monotone_constraints=
average_output=0

Tree=0
num_leaves=2
num_cat=0
split_feature=0
split_gain=10
threshold=0.5
decision_type=6
left_child=-1
right_child=-2
leaf_value=-1 2
leaf_weight=1 1
leaf_count=10 10
internal_value=0
internal_weight=2
internal_count=20
is_linear=0
shrinkage=1

Tree=1
num_leaves=1
num_cat=0
leaf_value=0.25
leaf_weight=1
leaf_count=20
is_linear=0
shrinkage=1

end of trees

feature_importances:
Column_0=10

parameters:
[objective: binary]
";

    fn sigmoid(x: f64) -> f32 {
        (1.0 / (1.0 + (-x).exp())) as f32
    }

    #[test]
    fn parse_and_predict_tiny_model() {
        let model = LightGbmModel::parse(TINY_MODEL).unwrap();
        assert_eq!(model.tree_count(), 2);
        assert_eq!(model.max_feature_idx(), 2567);
        // f0 = 0.25 <= 0.5 -> left leaf -1, raw -0.75
        assert!((model.predict_proba(&[0.25]) - sigmoid(-0.75)).abs() < 1e-6);
        // f0 = 0.9 > 0.5 -> right leaf 2, raw 2.25
        assert!((model.predict_proba(&[0.9]) - sigmoid(2.25)).abs() < 1e-6);
        // f0 = 0.0 is "missing" (missing_type=zero) + default-left.
        // Prove the missing path (not the <= comparison) decides by
        // moving the threshold below zero: 0.0 > -0.5 would go
        // right numerically, missing still goes left.
        let neg = LightGbmModel::parse(&TINY_MODEL.replace("threshold=0.5", "threshold=-0.5"))
            .unwrap();
        assert!((neg.predict_proba(&[0.0]) - sigmoid(-0.75)).abs() < 1e-6);
        assert!((neg.predict_proba(&[0.25]) - sigmoid(2.25)).abs() < 1e-6);
    }

    #[test]
    fn missing_goes_right_without_default_left() {
        // decision_type 4 = missing-is-zero, default right.
        let text = TINY_MODEL.replace("decision_type=6", "decision_type=4");
        let model = LightGbmModel::parse(&text).unwrap();
        assert!((model.predict_proba(&[0.0]) - sigmoid(2.25)).abs() < 1e-6);
        assert!((model.predict_proba(&[0.25]) - sigmoid(-0.75)).abs() < 1e-6);
    }

    #[test]
    fn deeper_tree_and_sigmoid_slope() {
        // root: f1 <= 10 -> leaf 0.5; else node1: f2 <= 3 -> -0.5 / 1.5
        let text = "\
tree
num_class=1
num_tree_per_iteration=1
max_feature_idx=2
objective=binary sigmoid:2

Tree=0
num_leaves=3
num_cat=0
split_feature=1 2
threshold=10 3
decision_type=0 0
left_child=-1 1
right_child=1 -3
leaf_value=0.5 -0.5 1.5
is_linear=0

end of trees
";
        // Fix the child wiring: root right -> node 1, node1 left ->
        // leaf 1 (-2), node1 right -> leaf 2 (-3).
        let text = text.replace("left_child=-1 1", "left_child=-1 -2");
        let model = LightGbmModel::parse(&text).unwrap();
        let f = |a: f32, b: f32, c: f32| model.predict_proba(&[a, b, c]);
        assert!((f(0.0, 5.0, 0.0) - sigmoid(0.5 * 2.0)).abs() < 1e-6);
        assert!((f(0.0, 20.0, 1.0) - sigmoid(-0.5 * 2.0)).abs() < 1e-6);
        assert!((f(0.0, 20.0, 9.0) - sigmoid(1.5 * 2.0)).abs() < 1e-6);
    }

    #[test]
    fn categorical_split_bitset() {
        // One categorical split on f0 (decision_type 9 = categorical
        // + missing-is-NaN, as in the real EMBER2024 models):
        // categories {3, 40} go left (bit 3 of word 0, bit 8 of
        // word 1), everything else right. threshold=0 is the cat
        // index, cat_boundaries slices cat_threshold.
        let text = "tree
num_class=1
num_tree_per_iteration=1
max_feature_idx=0
objective=binary sigmoid:1

Tree=0
num_leaves=2
num_cat=1
split_feature=0
threshold=0
decision_type=9
left_child=-1
right_child=-2
leaf_value=1.5 -0.5
cat_boundaries=0 2
cat_threshold=8 256
is_linear=0

end of trees
";
        let model = LightGbmModel::parse(text).unwrap();
        assert!((model.predict_proba(&[3.0]) - sigmoid(1.5)).abs() < 1e-6);
        assert!((model.predict_proba(&[40.0]) - sigmoid(1.5)).abs() < 1e-6);
        assert!((model.predict_proba(&[4.0]) - sigmoid(-0.5)).abs() < 1e-6);
        assert!((model.predict_proba(&[1000.0]) - sigmoid(-0.5)).abs() < 1e-6);
        assert!((model.predict_proba(&[f32::NAN]) - sigmoid(-0.5)).abs() < 1e-6);
        assert!((model.predict_proba(&[-1.0]) - sigmoid(-0.5)).abs() < 1e-6);
    }

    #[test]
    fn rejects_unsupported_or_corrupt_models() {
        // Multiclass, cat tables missing, linear, no trees, bad child.
        assert!(LightGbmModel::parse(&TINY_MODEL.replace("num_class=1", "num_class=3")).is_err());
        assert!(LightGbmModel::parse(&TINY_MODEL.replace("num_cat=0", "num_cat=1")).is_err());
        assert!(LightGbmModel::parse(&TINY_MODEL.replace("is_linear=0", "is_linear=1")).is_err());
        assert!(LightGbmModel::parse("tree\nnum_class=1\n").is_err());
        assert!(LightGbmModel::parse(&TINY_MODEL.replace("right_child=-2", "right_child=-9")).is_err());
        assert!(LightGbmModel::parse(&TINY_MODEL.replace("objective=binary", "objective=regression")).is_err());
        assert!(LightGbmModel::parse("").is_err());
    }

    fn fake_pe(machine: u16) -> Vec<u8> {
        let mut data = vec![0u8; 0x100];
        data[..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        data
    }

    #[test]
    fn pe_kind_by_machine() {
        assert_eq!(pe_kind(&fake_pe(0x014c)), Some(PeKind::Win32));
        assert_eq!(pe_kind(&fake_pe(0x8664)), Some(PeKind::Win64));
        assert_eq!(pe_kind(&fake_pe(0xaa64)), None); // ARM64: no model
        assert_eq!(pe_kind(b"not a pe at all........"), None);
        assert_eq!(pe_kind(&[]), None);
        let mut truncated = fake_pe(0x8664);
        truncated.truncate(0x40);
        assert_eq!(pe_kind(&truncated), None);
    }

    #[test]
    fn score_pe_chooses_model_and_caps_size() {
        let model = LightGbmModel::parse(TINY_MODEL).unwrap();
        let models = MlModels {
            win32: None,
            win64: Some(model),
        };
        assert!(models.any_loaded());
        assert_eq!(models.loaded_names(), vec!["EMBER2024_Win64"]);
        // Win64 PE scores through the Win64 model; feature vector
        // comes from ml_features (all-zero-ish for this stub, but
        // the contract is length + a probability in (0,1)).
        let scored = models.score_pe(&fake_pe(0x8664)).unwrap();
        assert_eq!(scored.model, "EMBER2024_Win64");
        assert!(scored.score > 0.0 && scored.score < 1.0);
        // Win32 PE with no Win32 model loaded -> None, not a guess.
        assert!(models.score_pe(&fake_pe(0x014c)).is_none());
        // Non-PE and oversize -> None.
        assert!(models.score_pe(b"MZ").is_none());
        let mut big = fake_pe(0x8664);
        big.resize((ML_MAX_BYTES + 1) as usize, 0);
        assert!(models.score_pe(&big).is_none());
        // No models at all -> scorer disabled.
        assert!(!MlModels::default().enabled());
    }
}
