/* SPDX-License-Identifier: Apache-2.0 */
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "jev_q4.h"

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

static size_t parse_i32_csv(const char *s, int32_t *out, size_t cap) {
    size_t n = 0;
    const char *p = s;
    while (*p && n < cap) {
        char *end = NULL;
        long v = strtol(p, &end, 10);
        CHECK(end != p);
        out[n++] = (int32_t)v;
        p = (*end == ',') ? (end + 1) : end;
    }
    return n;
}

static size_t parse_i8_csv(const char *s, int8_t *out, size_t cap) {
    size_t n = 0;
    const char *p = s;
    while (*p && n < cap) {
        char *end = NULL;
        long v = strtol(p, &end, 10);
        CHECK(end != p);
        out[n++] = (int8_t)v;
        p = (*end == ',') ? (end + 1) : end;
    }
    return n;
}

static size_t parse_i64_csv(const char *s, int64_t *out, size_t cap) {
    size_t n = 0;
    const char *p = s;
    while (*p && n < cap) {
        char *end = NULL;
        long long v = strtoll(p, &end, 10);
        CHECK(end != p);
        out[n++] = (int64_t)v;
        p = (*end == ',') ? (end + 1) : end;
    }
    return n;
}

static size_t verify_golden_tsv(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "FAIL: cannot open golden vector file: %s\n", path);
        exit(1);
    }

    char line[4096];
    size_t count = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';

        char *cols_str[13];
        size_t nf = 0;
        char *tok = line;
        while (nf < 13) {
            cols_str[nf++] = tok;
            char *tab = strchr(tok, '\t');
            if (!tab) break;
            *tab = '\0';
            tok = tab + 1;
        }
        CHECK(nf == 13);

        size_t rows = (size_t)strtoul(cols_str[1], NULL, 10);
        size_t cols = (size_t)strtoul(cols_str[2], NULL, 10);
        uint8_t tier_a = (uint8_t)strtoul(cols_str[3], NULL, 10);
        uint8_t tier_b = (uint8_t)strtoul(cols_str[4], NULL, 10);

        int32_t inp[64];
        int8_t weights[512];
        int64_t bias[64], exp_logits[64], got_logits[64];

        CHECK(parse_i32_csv(cols_str[5], inp, 64) == cols);
        CHECK(parse_i8_csv(cols_str[6], weights, 512) == rows * cols);
        CHECK(parse_i64_csv(cols_str[7], bias, 64) == rows);
        CHECK(parse_i64_csv(cols_str[8], exp_logits, 64) == rows);

        uint16_t exp_disc = (uint16_t)strtoul(cols_str[9], NULL, 10);
        uint8_t exp_conf = (uint8_t)strtoul(cols_str[10], NULL, 10);
        uint8_t exp_margin = (uint8_t)strtoul(cols_str[11], NULL, 10);
        int exp_band = (int)strtol(cols_str[12], NULL, 10);

        CHECK(jev_matvec_q4(inp, weights, rows, cols, bias, got_logits) == 0);
        for (size_t r = 0; r < rows; ++r) {
            if (got_logits[r] != exp_logits[r]) {
                fprintf(stderr, "FAIL %s logit[%zu]: got %lld exp %lld\n",
                        cols_str[0], r, (long long)got_logits[r], (long long)exp_logits[r]);
                exit(1);
            }
        }

        jev_classification_t cls;
        CHECK(jev_classify_q8_logits(got_logits, rows, tier_a, tier_b, &cls) == 0);
        if (cls.discriminant != exp_disc || cls.confidence_q8 != exp_conf ||
            cls.margin_q8 != exp_margin || (int)cls.band != exp_band) {
            fprintf(stderr, "FAIL %s classify: got (%u,%u,%u,%d) exp (%u,%u,%u,%d)\n",
                    cols_str[0], cls.discriminant, cls.confidence_q8, cls.margin_q8, (int)cls.band,
                    exp_disc, exp_conf, exp_margin, exp_band);
            exit(1);
        }
        count++;
    }
    fclose(fp);
    CHECK(count == 10);
    return count;
}

int main(int argc, char **argv) {
    const char *path = (argc > 1) ? argv[1] : "testvectors/jev-v1/q4_golden_vectors.tsv";
    const int64_t xs[] = {-1000000, -127, -1, 0, 1, 42, 65535, 1000000};
    for (size_t i = 0; i < sizeof(xs) / sizeof(xs[0]); ++i) {
        for (int8_t w = -8; w <= 7; ++w) {
            int64_t got = 0;
            CHECK(jev_shift_add_mul(xs[i], w, &got) == 0);
            CHECK(got == xs[i] * (int64_t)w);
        }
    }
    int64_t dummy = 0;
    CHECK(jev_shift_add_mul(10, 8, &dummy) == -1);
    CHECK(jev_shift_add_mul(10, -9, &dummy) == -1);
    CHECK(jev_shift_add_mul(INT64_MIN, -1, &dummy) == -1);
    CHECK(jev_shift_add_mul(INT64_MAX, 2, &dummy) == -1);
    CHECK(jev_shift_add_mul(INT64_MAX / 4 + 1, 7, &dummy) == -1);
    CHECK(jev_shift_add_mul(INT64_MIN / 4, -8, &dummy) == -1);

    int32_t ov_in[1] = {1};
    int8_t ov_w[1] = {1};
    int64_t ov_bias[1] = {INT64_MAX};
    int64_t ov_out[1] = {0};
    CHECK(jev_matvec_q4(ov_in, ov_w, 1, 1, ov_bias, ov_out) == -1);

    int64_t extreme_logits[2] = {INT64_MAX, INT64_MIN};
    jev_classification_t extreme_cls;
    CHECK(jev_classify_q8_logits(extreme_logits, 2, 200, 128, &extreme_cls) == 0);
    CHECK(extreme_cls.discriminant == 0);
    CHECK(extreme_cls.confidence_q8 == 255);
    CHECK(extreme_cls.margin_q8 == 255);
    CHECK(extreme_cls.band == JEV_BAND_TIER_A);

    CHECK(jev_exp_neg_q8_to_q16(0) == 65536ULL);
    CHECK(jev_exp_neg_q8_to_q16(1) == 65536ULL);
    CHECK(jev_exp_neg_q8_to_q16(INT64_MAX) == 65536ULL);
    CHECK(jev_exp_neg_q8_to_q16(INT64_MIN) == 0ULL);
    CHECK(jev_matvec_q4(ov_in, ov_w, SIZE_MAX, 2, ov_bias, ov_out) == -1);
    CHECK(jev_matvec_q4(NULL, ov_w, 1, 1, ov_bias, ov_out) == -1);
    CHECK(jev_classify_q8_logits(NULL, 2, 200, 128, &extreme_cls) == -1);

    size_t n = verify_golden_tsv(path);
    printf("C99 jev_q4 parity tests: OK (128 shift-add pairs + overflow checks + %zu/%zu cross-language golden vectors)\n", n, n);
    return 0;
}
