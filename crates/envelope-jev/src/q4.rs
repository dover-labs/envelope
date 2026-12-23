//! Q4 shift-and-add integer evaluator (`shift-add-tree/q4`).
//!
//! Integer-only arithmetic for bit-exact evaluation across ASIC masks, hosts,
//! and `wasm-det/1` dispute replay.

/// Calibration certainty band assigned from `margin_q8` against classifier thresholds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalibrationBand {
    TierAHighCertainty,
    TierBModerateCertainty,
    TierCLowConfidence,
}

impl CalibrationBand {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TierAHighCertainty => "TIER_A_HIGH_CERTAINTY",
            Self::TierBModerateCertainty => "TIER_B_MODERATE_CERTAINTY",
            Self::TierCLowConfidence => "TIER_C_LOW_CONFIDENCE",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "TIER_A_HIGH_CERTAINTY" => Some(Self::TierAHighCertainty),
            "TIER_B_MODERATE_CERTAINTY" => Some(Self::TierBModerateCertainty),
            "TIER_C_LOW_CONFIDENCE" => Some(Self::TierCLowConfidence),
            _ => None,
        }
    }

    pub const fn from_margin(margin_q8: u8, tier_a_min: u8, tier_b_min: u8) -> Self {
        if margin_q8 >= tier_a_min {
            Self::TierAHighCertainty
        } else if margin_q8 >= tier_b_min {
            Self::TierBModerateCertainty
        } else {
            Self::TierCLowConfidence
        }
    }
}

/// Deterministic fixed-point classification output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Classification {
    pub discriminant: u16,
    pub confidence_q8: u8,
    pub margin_q8: u8,
    pub calibration_band: CalibrationBand,
}

/// Exact shift-and-add decomposition for signed 4-bit weight `w` in `[-8, 7]`.
///
/// Uses zero hardware multipliers: only checked additions, subtractions, and negations.
pub fn shift_add_mul(x: i64, w: i8) -> Result<i64, &'static str> {
    let shl1 = |v: i64| v.checked_add(v);
    let shl2 = |v: i64| shl1(v).and_then(shl1);
    let shl3 = |v: i64| shl2(v).and_then(shl1);
    let checked = match w {
        0 => Some(0),
        1 => Some(x),
        -1 => x.checked_neg(),
        2 => shl1(x),
        -2 => shl1(x).and_then(i64::checked_neg),
        3 => shl1(x).and_then(|s| s.checked_add(x)),
        -3 => shl1(x).and_then(|s| s.checked_add(x)).and_then(i64::checked_neg),
        4 => shl2(x),
        -4 => shl2(x).and_then(i64::checked_neg),
        5 => shl2(x).and_then(|s| s.checked_add(x)),
        -5 => shl2(x).and_then(|s| s.checked_add(x)).and_then(i64::checked_neg),
        6 => shl2(x).and_then(|a| shl1(x).and_then(|b| a.checked_add(b))),
        -6 => shl2(x)
            .and_then(|a| shl1(x).and_then(|b| a.checked_add(b)))
            .and_then(i64::checked_neg),
        7 => shl3(x).and_then(|s| s.checked_sub(x)),
        -7 => shl3(x).and_then(|s| s.checked_sub(x)).and_then(i64::checked_neg),
        -8 => shl3(x).and_then(i64::checked_neg),
        _ => return Err("q4 weight out of range [-8, 7]"),
    };
    checked.ok_or("shift-and-add integer overflow")
}

/// Bit-exact Q4 matrix-vector accumulation `y[r] = bias[r] + sum_c shift_add_mul(x[c], W[r, c])`.
pub fn matvec_q4(
    input: &[i32],
    weights: &[i8],
    rows: usize,
    cols: usize,
    bias: &[i64],
) -> Result<Vec<i64>, &'static str> {
    if input.len() != cols || bias.len() != rows || rows.checked_mul(cols) != Some(weights.len()) {
        return Err("q4 layer dimension mismatch");
    }
    let mut out = Vec::with_capacity(rows);
    for r in 0..rows {
        let mut acc = bias[r];
        let row = &weights[r * cols..(r + 1) * cols];
        for (c, &w) in row.iter().enumerate() {
            let term = shift_add_mul(i64::from(input[c]), w)?;
            acc = acc.checked_add(term).ok_or("q4 accumulator overflow")?;
        }
        out.push(acc);
    }
    Ok(out)
}

/// Deterministic integer approximation of `2^16 * exp(d / 256)` for `d <= 0`.
fn exp_neg_q8_to_q16(delta_q8: i64) -> u64 {
    debug_assert!(delta_q8 <= 0);
    if delta_q8 >= 0 {
        return 65536;
    }
    const LN2_Q8: i64 = 177;
    if delta_q8 <= -16 * LN2_Q8 {
        return 0;
    }
    let neg = -delta_q8;
    let k = (neg / LN2_Q8) as u32;
    let r = (neg % LN2_Q8) as u64;

    let t1 = r << 8;
    let t2 = (r * r) >> 1;
    let t3 = (r * r * r) / (6 * 256);
    let poly = 65536u64.saturating_sub(t1).saturating_add(t2).saturating_sub(t3);
    poly >> k
}

/// Classify fixed-point Q8 logits into discriminant, `confidence_q8`, `margin_q8`, and band.
///
/// Ties break by lowest index.
pub fn classify_q8_logits(
    logits_q8: &[i64],
    tier_a_min: u8,
    tier_b_min: u8,
) -> Result<Classification, &'static str> {
    if logits_q8.len() < 2 || logits_q8.len() > usize::from(u16::MAX) {
        return Err("vocabulary must have between 2 and 65535 classes");
    }
    let mut best_idx = 0usize;
    let mut best_val = logits_q8[0];
    for (idx, &v) in logits_q8.iter().enumerate().skip(1) {
        if v > best_val {
            best_val = v;
            best_idx = idx;
        }
    }

    let mut sum_w: u128 = 0;
    let mut w_max: u128 = 0;
    let mut w_second: u128 = 0;
    for (i, &v) in logits_q8.iter().enumerate() {
        let w = u128::from(exp_neg_q8_to_q16(v.saturating_sub(best_val)));
        sum_w += w;
        if i == best_idx {
            w_max = w;
        } else if w > w_second {
            w_second = w;
        }
    }
    if sum_w == 0 {
        return Err("degenerate softmax denominator");
    }

    let confidence_q8 = ((w_max * 256) / sum_w).min(255) as u8;
    let margin_q8 = (((w_max.saturating_sub(w_second)) * 256) / sum_w).min(255) as u8;
    let calibration_band = CalibrationBand::from_margin(margin_q8, tier_a_min, tier_b_min);

    Ok(Classification {
        discriminant: best_idx as u16,
        confidence_q8,
        margin_q8,
        calibration_band,
    })
}
