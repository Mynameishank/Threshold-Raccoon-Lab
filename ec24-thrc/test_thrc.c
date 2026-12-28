//  test_thrc.c
//  Copyright (c) 2023 Raccoon Signature Team. See LICENSE.

//  === Threshold Raccoon signature scheme -- core scheme.

#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#include "thrc_core.h"
#include "sha3_t.h"
#include "nist_random.h"
#include "thrc_serial.h"
#include "dbg_util.h"

//  for deterministic testing..
//#define THRC_CHECKSUMS

//  standard library process time

static inline double cpu_clock_secs()
{
    return ((double)clock()) / ((double)CLOCKS_PER_SEC);
}

void print_bench(const char *lab, int div, double ts, uint64_t cc)
{
    printf("[CLK]\t%s(%d)\t%8.3f ms\t%8.3f Mcyc\n", lab, div,
           1000.0 * ts / ((double) div), 1E-6 * ((double)(cc / div)));
    fflush(stdout);
}

#define TS_CC_START { ts = cpu_clock_secs(); cc = plat_get_cycle(); }

#define TS_CC_END(lab) { \
    cc = plat_get_cycle() - cc; \
    ts = cpu_clock_secs() - ts; \
    print_bench(lab, act_sz, ts, cc); \
}

#define TS_CC_END1(lab) { \
    cc = plat_get_cycle() - cc; \
    ts = cpu_clock_secs() - ts; \
    print_bench(lab, 1, ts, cc); \
}


//  --- threshold test / simulation code

int test_thrc(int act_sz, int th_t, int th_n)
{
    const thrc_param_t *par;
    int i, j;
    XALIGN(32) thrc_vk_t vk;
    XALIGN(32) thrc_sig_t sig;

    uint8_t mu[THRC_MU_SZ];
    uint8_t sid[THRC_SID_SZ];

    if (th_t < 1 || th_t > th_n || act_sz < th_t || th_n < 2 || act_sz < 2 ||
        act_sz > th_n || th_n > THRC_N_MAX) {
        fprintf(stderr,
                "Illegal parameters |act|=%d, T=%d, N=%d\n",
                act_sz, th_t, th_n);
        return -1;
    }

    //  benchmarking
    double ts;
    uint64_t cc;

    size_t l = 0;

    //  test parameters

    par     = &par_thrc128;

    int64_t act[THRC_N_MAX];

    for (i = 0; i < act_sz; i++) {
        act[i] = i;
    }

    // LAB: custom signer selection (1-based input)
    const char *lab_act = getenv("THRC_LAB_ACT");

    if (lab_act != NULL) {
        const char *cur = lab_act;

        for (i = 0; i < act_sz; i++) {
            char *end;
            long id = strtol(cur, &end, 10);

            if (end == cur || id < 1 || id > th_n ||
                (i > 0 && id - 1 <= act[i-1]) ||
                (i + 1 < act_sz && *end != ',') ||
                (i + 1 == act_sz && *end != '\0')) {
                fprintf(stderr, "LAB invalid signer list\n");
                return 2;
            }

            act[i] = id - 1;
            if (i + 1 < act_sz)
                cur = end + 1;
        }
    }

    printf("LAB signers=");
    for (i = 0; i < act_sz; i++)
        printf("%s%lld", i ? "," : "",
               (long long)act[i] + 1);
    printf("\n");


    //

    uint8_t         *buf = NULL;
    size_t          mem_buf_sz = th_n * 0x10000;
    thrc_sk_t       *sk = NULL;
    size_t          mem_sk_sz = th_n * sizeof(thrc_sk_t);
    thrc_view_t     *view = NULL;
    size_t          mem_view_sz = act_sz * sizeof(thrc_view_t);
    thrc_ctrb_1_t   *ctrb_1 = NULL;
    size_t          mem_ctrb_1_sz = act_sz * sizeof(thrc_ctrb_1_t);
    thrc_ctrb_2_t   *ctrb_2 = NULL;
    size_t          mem_ctrb_2_sz = act_sz * sizeof(thrc_ctrb_2_t);
    thrc_ctrb_3_t   *ctrb_3 = NULL;
    size_t          mem_ctrb_3_sz = act_sz * sizeof(thrc_ctrb_3_t);

    //  get aligned work memory

    if (posix_memalign((void **) &buf,    32, mem_buf_sz)    ||
        posix_memalign((void **) &sk,     32, mem_sk_sz)     ||
        posix_memalign((void **) &view,   32, mem_view_sz)   ||
        posix_memalign((void **) &ctrb_1, 32, mem_ctrb_1_sz) ||
        posix_memalign((void **) &ctrb_2, 32, mem_ctrb_2_sz) ||
        posix_memalign((void **) &ctrb_3, 32, mem_ctrb_3_sz)) {
        perror("posix_memalign()");
        return 0;
    }

    /*
    printf("thrc_sk_t      %p %zu\n", sk, sizeof(thrc_sk_t));
    printf("thrc_view_t    %p %zu\n", view, sizeof(thrc_view_t));
    printf("thrc_ctrb_1_t  %p %zu\n", ctrb_1, sizeof(thrc_ctrb_1_t));
    printf("thrc_ctrb_2_t  %p %zu\n", ctrb_2, sizeof(thrc_ctrb_2_t));
    printf("thrc_ctrb_3_t  %p %zu\n", ctrb_3, sizeof(thrc_ctrb_3_t));
    */

    uint8_t vk_b[10000];        //  verification key
    size_t vk_sz = 0;
    uint8_t sig_b[100000];      //  signature
    size_t sig_sz = 0;

    for (i = 0; i < RACC_CRH; i++) {
        mu[i] = i;
        sid[i] = 100+i;
    }

    //  initialize nist pseudo random
    uint8_t seed[48];

    for (i = 0; i < 48; i++) {
        seed[i] = i;
    }
#ifndef THRC_CHECKSUMS
    if (getrandom(seed, sizeof(seed), GRND_NONBLOCK) != sizeof(seed)) {
        perror("getrandom()");
    }
#endif
    dbg_hex("seed", seed, sizeof(seed));

    nist_randombytes_init(seed, NULL, 256);

    printf("\n[SIZ]\tT\t =%9d\n[SIZ]\tN\t =%9d\n", th_t, th_n);

    //  key generation

    printf("--- Key Generation: ---\n");

    ts = cpu_clock_secs();
    cc = plat_get_cycle();

    TS_CC_START
    thrc_keygen(&vk, sk, th_t, th_n, par);
    TS_CC_END("thrc_keygen")

    //  test serialize & deserialize

    dbg_dim("vk: t", &vk.t, par->k);
    dbg_hex("vk: A_seed", vk.a_seed, THRC_AS_SZ);

    
    // LAB: coefficient range diagnostics
    if (getenv("THRC_LAB_RANGE") != NULL) {
        size_t neg = 0, high = 0;
        for (int a = 0; a < 1; a++) {
            for (int b = 0; b < par->k; b++) {
                for (int c = 0; c < RACC_N; c++) {
                    int64_t x = vk.t[b][c];
                    if (x < 0)
                        neg++;
                    else if (x >= (RACC_Q >> par->nu_t))
                        high++;
                }
            }
        }

        printf("RANGE pk neg=%zu high=%zu\n",
               neg, high);
    }

    vk_sz = thrc_encode_vk(vk_b, &vk, par);
    printf("SER vk = %zu\n", vk_sz);

    // LAB: custom message
    const char *lab_msg = getenv("THRC_LAB_MSG");
    uint8_t lab_bad_mu[THRC_MU_SZ];

    if (lab_msg != NULL) {
        sha3_t ctx;
        const uint8_t domain[] = "THRC-LAB-MSG-v1";
        const uint8_t suffix[] = "!";

        sha3_init(&ctx, SHAKE256_RATE);
        sha3_absorb(&ctx, domain, sizeof(domain)-1);
        sha3_absorb(&ctx, vk_b, vk_sz);
        sha3_absorb(&ctx, (const uint8_t *)lab_msg,
                    strlen(lab_msg));
        sha3_t altered = ctx;

        sha3_pad(&ctx, SHAKE_PAD);
        sha3_squeeze(&ctx, mu, sizeof(mu));

        sha3_absorb(&altered, suffix, 1);
        sha3_pad(&altered, SHAKE_PAD);
        sha3_squeeze(&altered, lab_bad_mu,
                     sizeof(lab_bad_mu));

        if (getrandom(sid, sizeof(sid), 0)
                != sizeof(sid)) {
            fprintf(stderr, "LAB session generation failed\n");
            return 1;
        }

        printf("LAB message_bytes=%zu\n", strlen(lab_msg));
    }

    memset(&vk, 0xAA, sizeof(vk));
    printf("DES vk = %zu\n", thrc_decode_vk(&vk, vk_b, par));

    l = 0;
    for (i = 0; i < th_n; i++) {
        l += thrc_encode_sk(buf + l, &sk[i], th_n, par);
    }
    printf("SER sk = %zu\n", l);
    size_t sk_sz = l;

    memset(sk, 0xBB, mem_sk_sz);
    l = 0;
    for (i = 0; i < th_n; i++) {
        l += thrc_decode_sk(&sk[i], buf + l, th_n, par);
    }
    printf("DES sk = %zu\n", l);


#ifdef THRC_CHECKSUMS
    for (i = 0; i < th_n; i++) {
        printf("%d\t", i);
        dbg_dim("s", sk[i].s, par->ell);
    }
#endif

    //  === sign, round 1

    printf("--- Round 1: ---\n");

    TS_CC_START

    for (i = 0; i < act_sz; i++) {
        j = act[i];
        if (!thrc_sign_1(&view[i], &ctrb_1[i],
                    &vk, &sk[j], sid, act, act_sz, mu, par )) {
            printf("FAIL: thrc_sign_1() i= %d j= %d\n", i, j);
        }
#ifdef THRC_CHECKSUMS
        printf("%d\t", i);
        dbg_dim("m", ctrb_1[i].m, par->ell);
        dbg_hex("cmt", ctrb_1[i].cmt, RACC_CRH);
#endif
    }

    TS_CC_END("thrc_sign_1")

    //  test serialize & deserialize
    l = 0;
    for (i = 0; i < act_sz; i++) {
        l += thrc_encode_ctrb_1(buf + l, &ctrb_1[i], par);
    }
    
    // LAB: coefficient range diagnostics
    if (getenv("THRC_LAB_RANGE") != NULL) {
        size_t neg = 0, high = 0;
        for (int a = 0; a < act_sz; a++) {
            for (int b = 0; b < par->ell; b++) {
                for (int c = 0; c < RACC_N; c++) {
                    int64_t x = ctrb_1[a].m[b][c];
                    if (x < 0)
                        neg++;
                    else if (x >= RACC_Q)
                        high++;
                }
            }
        }

        printf("RANGE r1 neg=%zu high=%zu\n",
               neg, high);
    }

    printf("SER ctrb_1 = %zu\n", l);

    memset(ctrb_1, 0x11, sizeof(mem_ctrb_1_sz));
    l = 0;
    for (i = 0; i < act_sz; i++) {
        l += thrc_decode_ctrb_1(&ctrb_1[i], buf + l, par);
    }
    size_t ctrb_1_sz = l;
    printf("DES ctrb_1 = %zu\n", l);

    //  === sign, round 2

    printf("--- Round 2: ---\n");

    TS_CC_START

    for (i = 0; i < act_sz; i++) {
        j = act[i];
        if (!thrc_sign_2(&view[i], &ctrb_2[i], ctrb_1)) {
            printf("FAIL: thrc_sign_2() i= %d j= %d\n", i, j);
        }
#ifdef THRC_CHECKSUMS
        printf("%d\t", i);
        dbg_dim("w", ctrb_2[i].w, par->k);
#endif
    }

    TS_CC_END("thrc_sign_2")

    //  test serialize & deserialize

    l = 0;
    for (i = 0; i < act_sz; i++) {
        l += thrc_encode_ctrb_2(buf + l, &ctrb_2[i], act_sz, par);
    }
    
    // LAB: coefficient range diagnostics
    if (getenv("THRC_LAB_RANGE") != NULL) {
        size_t neg = 0, high = 0;
        for (int a = 0; a < act_sz; a++) {
            for (int b = 0; b < par->k; b++) {
                for (int c = 0; c < RACC_N; c++) {
                    int64_t x = ctrb_2[a].w[b][c];
                    if (x < 0)
                        neg++;
                    else if (x >= RACC_Q)
                        high++;
                }
            }
        }

        printf("RANGE r2 neg=%zu high=%zu\n",
               neg, high);
    }

    size_t ctrb_2_sz = l;
    printf("SER ctrb_2 = %zu\n", l);

    memset(ctrb_2, 0x22, sizeof(mem_ctrb_2_sz));
    l = 0;
    for (i = 0; i < act_sz; i++) {
        l += thrc_decode_ctrb_2(&ctrb_2[i], buf + l, act_sz, par);
    }
    printf("DES ctrb_2 = %zu\n", l);

    //  === sign, round 3

    printf("--- Round 3: ---\n");

    TS_CC_START

    for (i = 0; i < act_sz; i++) {
        j = act[i];
        if (!thrc_sign_3(&view[i], &ctrb_3[i], ctrb_2)) {
            printf("FAIL: thrc_sign_3() i= %d j= %d\n", i, j);
        }
#ifdef THRC_CHECKSUMS
        printf("%d\t", i);
        dbg_dim("z", ctrb_3[i].z, par->ell);
#endif
    }

    TS_CC_END("thrc_sign_3")

    // LAB: R3 paired normalization
    thrc_ctrb_3_t *lab_r3 = NULL;
    size_t lab_changed = 0;
    const int64_t lab_q = (int64_t)RACC_Q;

    if (getenv("THRC_LAB_R3_PAIR") != NULL) {
        if (posix_memalign((void **)&lab_r3, 32,
                          mem_ctrb_3_sz) != 0) {
            fprintf(stderr, "LAB allocation failed\n");
            return 1;
        }

        memcpy(lab_r3, ctrb_3, mem_ctrb_3_sz);

        for (int a = 0; a < act_sz; a++) {
            for (int b = 0; b < par->ell; b++) {
                for (int c = 0; c < RACC_N; c++) {
                    int64_t x = lab_r3[a].z[b][c];
                    int64_t y = x % lab_q;

                    if (y < 0)
                        y += lab_q;

                    if (x != y)
                        lab_changed++;

                    lab_r3[a].z[b][c] = y;
                }
            }
        }
    }


    //  test serialize & deserialize

    l = 0;
    for (i = 0; i < act_sz; i++) {
        l += thrc_encode_ctrb_3(buf + l, &ctrb_3[i], par);
    }
    
    // LAB: coefficient range diagnostics
    if (getenv("THRC_LAB_RANGE") != NULL) {
        size_t neg = 0, high = 0;
        for (int a = 0; a < act_sz; a++) {
            for (int b = 0; b < par->ell; b++) {
                for (int c = 0; c < RACC_N; c++) {
                    int64_t x = ctrb_3[a].z[b][c];
                    if (x < 0)
                        neg++;
                    else if (x >= RACC_Q)
                        high++;
                }
            }
        }

        printf("RANGE r3 neg=%zu high=%zu\n",
               neg, high);
    }

    size_t ctrb_3_sz = l;
    printf("SER ctrb_3 = %zu\n", l);

    memset(ctrb_3, 0x33, sizeof(mem_ctrb_3_sz));
    l = 0;
    for (i = 0; i < act_sz; i++) {
        l += thrc_decode_ctrb_3(&ctrb_3[i], buf + l, par);
    }
    printf("DES ctrb_3 = %zu\n", l);

    if (lab_r3 != NULL) {
        XALIGN(32) thrc_sig_t old_sig;
        size_t residue_mismatch = 0;
        size_t roundtrip_mismatch = 0;

        // Compare the original decoded coefficients
        // against the canonical representatives.
        for (int a = 0; a < act_sz; a++) {
            for (int b = 0; b < par->ell; b++) {
                for (int c = 0; c < RACC_N; c++) {
                    int64_t x = ctrb_3[a].z[b][c] % lab_q;
                    if (x < 0)
                        x += lab_q;

                    if (x != lab_r3[a].z[b][c])
                        residue_mismatch++;
                }
            }
        }

        // Test the original path.
        bool old_combine = thrc_combine(
            &old_sig, &vk, mu, act_sz,
            ctrb_1, ctrb_2, ctrb_3, par);

        bool old_verify = old_combine &&
            thrc_verify(&vk, mu, &old_sig, par);

        // Encode and decode the normalized copy.
        l = 0;
        for (int a = 0; a < act_sz; a++)
            l += thrc_encode_ctrb_3(
                buf + l, &lab_r3[a], par);

        l = 0;
        for (int a = 0; a < act_sz; a++)
            l += thrc_decode_ctrb_3(
                &ctrb_3[a], buf + l, par);

        for (int a = 0; a < act_sz; a++) {
            for (int b = 0; b < par->ell; b++) {
                for (int c = 0; c < RACC_N; c++) {
                    if (ctrb_3[a].z[b][c] !=
                        lab_r3[a].z[b][c])
                        roundtrip_mismatch++;
                }
            }
        }

        printf("R3PAIR old=%s changed=%zu "
               "residue_mismatch=%zu "
               "roundtrip_mismatch=%zu\n",
               old_verify ? "PASS" : "FAIL",
               lab_changed,
               residue_mismatch,
               roundtrip_mismatch);

        free(lab_r3);
    }


    //  === sign, combine

    printf("--- Combine: ---\n");

    TS_CC_START

    bool combine_ok = thrc_combine(
        &sig, &vk, mu, act_sz,
        ctrb_1, ctrb_2, ctrb_3, par);

    TS_CC_END1("thrc_combine")

    if (!combine_ok) {
        printf("FAIL: thrc_combine()\n");
        printf("DIAG combine=FAIL\n");
        printf("DIAG pre=SKIP\n");
        printf("DIAG decode=SKIP\n");
        printf("DIAG post=SKIP\n");

        free(buf);
        free(sk);
        free(view);
        free(ctrb_1);
        free(ctrb_2);
        free(ctrb_3);

        return 1;
    }

    printf("DIAG combine=PASS\n");

    dbg_hex("sig c:", sig.ch, RACC_CH_SZ);
    dbg_dim("sig z:", sig.z, par->ell);
    dbg_dim("sig h:", sig.h, par->k);

    //  === verify

    printf("DIAG pre=%s\n",
        thrc_verify(&vk, mu, &sig, par) ? "PASS" : "FAIL");

    sig_sz = thrc_encode_sig(sig_b, sizeof(sig_b), &sig, par);
    printf("SER sig = %zu\n", sig_sz);

    
    // LAB: paired decoder and negative tests
    {
        extern size_t thrc_decode_sig_original(
            thrc_sig_t *, const uint8_t *, size_t,
            const thrc_param_t *);

        XALIGN(32) thrc_sig_t pair_sig;

        if (sig_sz > RACC_CH_SZ) {
            memset(&pair_sig, 0, sizeof(pair_sig));

            size_t old_len = thrc_decode_sig_original(
                &pair_sig, sig_b, sig_sz, par);

            bool old_ok = old_len == sig_sz &&
                thrc_verify(&vk, mu, &pair_sig, par);

            printf("PAIR old=%s\n",
                old_ok ? "PASS" : "FAIL");

            memset(&pair_sig, 0, sizeof(pair_sig));

            size_t cut_len = thrc_decode_sig(
                &pair_sig, sig_b, sig_sz - 1, par);

            printf("NEG truncated=%s\n",
                cut_len == 0 ? "PASS" : "FAIL");

            size_t short_len = thrc_decode_sig(
                &pair_sig, sig_b, RACC_CH_SZ, par);

            printf("NEG short=%s\n",
                short_len == 0 ? "PASS" : "FAIL");
        }
    }

    memset(&sig, 0xCC, sizeof(sig));
    size_t diag_decoded = sig_sz > RACC_CH_SZ
        ? thrc_decode_sig(&sig, sig_b, sig_sz, par) : 0;

    printf("thrc_decode_sig: %zu (%zu)\n",
        diag_decoded, sig_sz);

    printf("DIAG decode=%s\n",
        diag_decoded == sig_sz && sig_sz != 0
        ? "PASS" : "FAIL");

    printf("--- Verify: ---\n");

    TS_CC_START

    if (diag_decoded != sig_sz || sig_sz == 0) {
        printf("DIAG post=SKIP\n");
    } else if (!thrc_verify(&vk, mu, &sig, par)) {
        printf("DIAG post=FAIL\n");
        printf("FAIL: thrc_verify()\n");
    } else {
        printf("DIAG post=PASS\n");
        printf("Verify OK.\n");
    }

    TS_CC_END1("thrc_verify")

    // LAB: message and signature tampering tests
    if (lab_msg != NULL &&
        diag_decoded == sig_sz && sig_sz != 0 &&
        thrc_verify(&vk, mu, &sig, par)) {

        bool changed_msg = thrc_verify(
            &vk, lab_bad_mu, &sig, par);

        printf("NEG message=%s\n",
               changed_msg ? "FAIL" : "PASS");

        XALIGN(32) thrc_sig_t lab_bad_sig;
        memcpy(&lab_bad_sig, &sig, sizeof(sig));
        lab_bad_sig.ch[0] ^= 1;

        bool changed_sig = thrc_verify(
            &vk, mu, &lab_bad_sig, par);

        printf("NEG signature=%s\n",
               changed_sig ? "FAIL" : "PASS");
    }


    //  summary
    printf("[SIZ]\t|vk|\t =%9zu\n", vk_sz);
    printf("[SIZ]\t|sk|\t =%9zu\n", sk_sz);
    printf("[SIZ]\t|sk|/N\t =%9zu\n", sk_sz / th_n);
    printf("[SIZ]\t|sig|\t =%9zu\n", sig_sz);
    l = ctrb_1_sz + ctrb_2_sz + ctrb_3_sz;
    printf("[SIZ]\t|ctrb|\t =%9zu +%9zu +%9zu\t= %9zu\n",
        ctrb_1_sz, ctrb_2_sz, ctrb_3_sz, l);
    printf("[SIZ]\t|ctrb|/T =%9zu +%9zu +%9zu\t= %9zu\n",
        ctrb_1_sz / act_sz, ctrb_2_sz / act_sz, ctrb_3_sz / act_sz,
        l / act_sz);

    printf("\n");

    free(buf);
    free(sk);
    free(view);
    free(ctrb_1);
    free(ctrb_2);
    free(ctrb_3);

    return 0;
}

int main(int argc, char **argv)
{
    int th_t = 0, th_n = 0, act_sz = 0;
    if (argc != 4) {
        fprintf(stderr, "Usage: <xtest> |act| T N\n");
        return -1;
    }
    act_sz = atoi(argv[1]);
    th_t = atoi(argv[2]);
    th_n = atoi(argv[3]);

    return test_thrc(act_sz, th_t, th_n);
}

