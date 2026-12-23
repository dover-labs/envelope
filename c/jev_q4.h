/* SPDX-License-Identifier: Apache-2.0 */
#ifndef JEV_Q4_H
#define JEV_Q4_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    JEV_BAND_TIER_A = 0,
    JEV_BAND_TIER_B = 1,
    JEV_BAND_TIER_C = 2
} jev_calibration_band_t;

typedef struct {
    uint16_t discriminant;
    uint8_t confidence_q8;
    uint8_t margin_q8;
    jev_calibration_band_t band;
} jev_classification_t;

static inline int jev_checked_add_i64(int64_t a, int64_t b, int64_t *out) {
    if (!out) return -1;
    if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) {
        return -1;
    }
    *out = a + b;
    return 0;
}

static inline int jev_checked_sub_i64(int64_t a, int64_t b, int64_t *out) {
    if (!out) return -1;
    if ((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b)) {
        return -1;
    }
    *out = a - b;
    return 0;
}

static inline int jev_checked_neg_i64(int64_t a, int64_t *out) {
    if (!out || a == INT64_MIN) return -1;
    *out = -a;
    return 0;
}

static inline int jev_shift_add_mul(int64_t x, int8_t w, int64_t *out) {
    if (!out) return -1;
    int64_t s1 = 0, s2 = 0, s3 = 0, tmp = 0;

    switch (w) {
        case 0:
            *out = 0;
            return 0;
        case 1:
            *out = x;
            return 0;
        case -1:
            return jev_checked_neg_i64(x, out);
        case 2:
            return jev_checked_add_i64(x, x, out);
        case -2:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            return jev_checked_neg_i64(s1, out);
        case 3:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            return jev_checked_add_i64(s1, x, out);
        case -3:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            if (jev_checked_add_i64(s1, x, &tmp) != 0) return -1;
            return jev_checked_neg_i64(tmp, out);
        case 4:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            return jev_checked_add_i64(s1, s1, out);
        case -4:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            if (jev_checked_add_i64(s1, s1, &s2) != 0) return -1;
            return jev_checked_neg_i64(s2, out);
        case 5:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            if (jev_checked_add_i64(s1, s1, &s2) != 0) return -1;
            return jev_checked_add_i64(s2, x, out);
        case -5:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            if (jev_checked_add_i64(s1, s1, &s2) != 0) return -1;
            if (jev_checked_add_i64(s2, x, &tmp) != 0) return -1;
            return jev_checked_neg_i64(tmp, out);
        case 6:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            if (jev_checked_add_i64(s1, s1, &s2) != 0) return -1;
            return jev_checked_add_i64(s2, s1, out);
        case -6:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            if (jev_checked_add_i64(s1, s1, &s2) != 0) return -1;
            if (jev_checked_add_i64(s2, s1, &tmp) != 0) return -1;
            return jev_checked_neg_i64(tmp, out);
        case 7:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            if (jev_checked_add_i64(s1, s1, &s2) != 0) return -1;
            if (jev_checked_add_i64(s2, s2, &s3) != 0) return -1;
            return jev_checked_sub_i64(s3, x, out);
        case -7:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            if (jev_checked_add_i64(s1, s1, &s2) != 0) return -1;
            if (jev_checked_add_i64(s2, s2, &s3) != 0) return -1;
            if (jev_checked_sub_i64(s3, x, &tmp) != 0) return -1;
            return jev_checked_neg_i64(tmp, out);
        case -8:
            if (jev_checked_add_i64(x, x, &s1) != 0) return -1;
            if (jev_checked_add_i64(s1, s1, &s2) != 0) return -1;
            if (jev_checked_add_i64(s2, s2, &s3) != 0) return -1;
            return jev_checked_neg_i64(s3, out);
        default:
            return -1;
    }
}

static inline int jev_matvec_q4(
    const int32_t *input,
    const int8_t *weights,
    size_t rows,
    size_t cols,
    const int64_t *bias,
    int64_t *out
) {
    if (rows > 0U && (!bias || !out)) return -1;
    if (rows > 0U && cols > 0U && (!input || !weights)) return -1;
    if (rows > 0U && cols > SIZE_MAX / rows) return -1;
    for (size_t r = 0; r < rows; ++r) {
        int64_t acc = bias[r];
        const int8_t *row = weights + (r * cols);
        for (size_t c = 0; c < cols; ++c) {
            int64_t term = 0;
            if (jev_shift_add_mul((int64_t)input[c], row[c], &term) != 0) {
                return -1;
            }
            if (jev_checked_add_i64(acc, term, &acc) != 0) {
                return -1;
            }
        }
        out[r] = acc;
    }
    return 0;
}

static inline uint64_t jev_exp_neg_q8_to_q16(int64_t delta_q8) {
    const int64_t ln2_q8 = 177;
    if (delta_q8 >= 0) {
        return 65536ULL;
    }
    if (delta_q8 <= -16 * ln2_q8) {
        return 0;
    }
    int64_t neg = -delta_q8;
    uint32_t k = (uint32_t)(neg / ln2_q8);
    uint64_t r = (uint64_t)(neg % ln2_q8);
    uint64_t t1 = r << 8;
    uint64_t t2 = (r * r) >> 1;
    uint64_t t3 = (r * r * r) / (6ULL * 256ULL);
    uint64_t poly = 65536ULL;
    poly = (poly > t1) ? (poly - t1) : 0ULL;
    poly += t2;
    poly = (poly > t3) ? (poly - t3) : 0ULL;
    return poly >> k;
}

static inline jev_calibration_band_t jev_band_from_margin(
    uint8_t margin_q8,
    uint8_t tier_a_min,
    uint8_t tier_b_min
) {
    if (margin_q8 >= tier_a_min) return JEV_BAND_TIER_A;
    if (margin_q8 >= tier_b_min) return JEV_BAND_TIER_B;
    return JEV_BAND_TIER_C;
}

static inline int jev_classify_q8_logits(
    const int64_t *logits_q8,
    size_t len,
    uint8_t tier_a_min,
    uint8_t tier_b_min,
    jev_classification_t *out
) {
    const uint64_t clamp_mag = 16ULL * 177ULL;
    if (len < 2U || len > 65535U || !logits_q8 || !out) {
        return -1;
    }
    size_t best_idx = 0;
    int64_t best_val = logits_q8[0];
    for (size_t i = 1; i < len; ++i) {
        if (logits_q8[i] > best_val) {
            best_val = logits_q8[i];
            best_idx = i;
        }
    }

    uint64_t sum_w = 0;
    uint64_t w_max = 0;
    uint64_t w_second = 0;
    for (size_t i = 0; i < len; ++i) {
        int64_t delta = 0;
        if (logits_q8[i] < best_val) {
            uint64_t diff = (uint64_t)best_val - (uint64_t)logits_q8[i];
            delta = (diff >= clamp_mag) ? -(int64_t)clamp_mag : -(int64_t)diff;
        }
        uint64_t w = jev_exp_neg_q8_to_q16(delta);
        sum_w += w;
        if (i == best_idx) {
            w_max = w;
        } else if (w > w_second) {
            w_second = w;
        }
    }
    if (sum_w == 0U) {
        return -1;
    }

    uint64_t conf_raw = (w_max * 256ULL) / sum_w;
    uint64_t margin_num = (w_max > w_second) ? (w_max - w_second) : 0ULL;
    uint64_t margin_raw = (margin_num * 256ULL) / sum_w;

    out->discriminant = (uint16_t)best_idx;
    out->confidence_q8 = (uint8_t)((conf_raw > 255ULL) ? 255ULL : conf_raw);
    out->margin_q8 = (uint8_t)((margin_raw > 255ULL) ? 255ULL : margin_raw);
    out->band = jev_band_from_margin(out->margin_q8, tier_a_min, tier_b_min);
    return 0;
}

#endif
