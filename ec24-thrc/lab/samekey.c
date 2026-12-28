#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include "thrc_core.h"
#include "thrc_serial.h"
#include "nist_random.h"
#include "sha3_t.h"

static const thrc_param_t *par = &par_thrc128;

static thrc_vk_t vk, wrong_vk;
static thrc_sk_t sk[3], wrong_sk[3];

static thrc_view_t view[3];
static thrc_ctrb_1_t r1[3];
static thrc_ctrb_2_t r2[3];
static thrc_ctrb_3_t r3[3];

static uint8_t pk_bytes[10000];
static size_t pk_len;

static void digest(uint8_t *out,
                   const char *msg, int altered)
{
    sha3_t ctx;
    const uint8_t domain[] = "THRC-LAB-MSG-v1";
    const uint8_t suffix[] = "!";

    sha3_init(&ctx, SHAKE256_RATE);
    sha3_absorb(&ctx, domain, sizeof(domain)-1);
    sha3_absorb(&ctx, pk_bytes, pk_len);
    sha3_absorb(&ctx, (const uint8_t *)msg,
                strlen(msg));

    if (altered)
        sha3_absorb(&ctx, suffix, 1);

    sha3_pad(&ctx, SHAKE_PAD);
    sha3_squeeze(&ctx, out, THRC_MU_SZ);
}

static int sign_test(const int64_t *act, int n,
                     const char *msg)
{
    uint8_t sid[THRC_SID_SZ];
    uint8_t mu[THRC_MU_SZ];
    uint8_t bad_mu[THRC_MU_SZ];
    uint8_t wire[65536];
    uint8_t sig_bytes[100000];

    thrc_sig_t sig, decoded, altered;
    size_t len;

    if (getrandom(sid, sizeof(sid), 0)
        != sizeof(sid))
        return 0;

    digest(mu, msg, 0);
    digest(bad_mu, msg, 1);

    memset(view, 0, sizeof(view));
    memset(r1, 0, sizeof(r1));
    memset(r2, 0, sizeof(r2));
    memset(r3, 0, sizeof(r3));

    for (int i = 0; i < n; i++) {
        if (!thrc_sign_1(
            &view[i], &r1[i], &vk,
            &sk[act[i]], sid, act, n, mu, par))
            return 0;
    }

    for (int i = 0; i < n; i++) {
        len = thrc_encode_ctrb_1(
            wire, &r1[i], par);
        memset(&r1[i], 0, sizeof(r1[i]));
        if (!len || thrc_decode_ctrb_1(
            &r1[i], wire, par) != len)
            return 0;
    }

    for (int i = 0; i < n; i++) {
        if (!thrc_sign_2(&view[i], &r2[i], r1))
            return 0;
    }

    for (int i = 0; i < n; i++) {
        len = thrc_encode_ctrb_2(
            wire, &r2[i], n, par);
        memset(&r2[i], 0, sizeof(r2[i]));
        if (!len || thrc_decode_ctrb_2(
            &r2[i], wire, n, par) != len)
            return 0;
    }

    for (int i = 0; i < n; i++) {
        if (!thrc_sign_3(&view[i], &r3[i], r2))
            return 0;
    }

    for (int i = 0; i < n; i++) {
        len = thrc_encode_ctrb_3(
            wire, &r3[i], par);
        memset(&r3[i], 0, sizeof(r3[i]));
        if (!len || thrc_decode_ctrb_3(
            &r3[i], wire, par) != len)
            return 0;
    }

    if (!thrc_combine(
        &sig, &vk, mu, n, r1, r2, r3, par))
        return 0;

    if (!thrc_verify(&vk, mu, &sig, par))
        return 0;

    len = thrc_encode_sig(
        sig_bytes, sizeof(sig_bytes), &sig, par);

    if (!len || thrc_decode_sig(
        &decoded, sig_bytes, len, par) != len)
        return 0;

    if (!thrc_verify(&vk, mu, &decoded, par))
        return 0;

    /* Negative verification tests */
    int msg_ok = !thrc_verify(
        &vk, bad_mu, &decoded, par);

    memcpy(&altered, &decoded, sizeof(altered));
    altered.ch[0] ^= 1;

    int sig_ok = !thrc_verify(
        &vk, mu, &altered, par);

    int wrong_key_ok = !thrc_verify(
        &wrong_vk, mu, &decoded, par);

    printf("Verify: PASS | Signature: %zu bytes\n",
           len);

    printf("NEG message=%s signature=%s wrong_key=%s\n",
           msg_ok ? "PASS" : "FAIL",
           sig_ok ? "PASS" : "FAIL",
           wrong_key_ok ? "PASS" : "FAIL");

    return msg_ok && sig_ok && wrong_key_ok;
}

int main(int argc, char **argv)
{
    const char *msg = argc > 1 ?
        argv[1] : "Threshold Raccoon test";

    uint8_t seed[48];
    uint8_t fingerprint[32];

    if (getrandom(seed, sizeof(seed), 0)
        != sizeof(seed))
        return 1;

    nist_randombytes_init(seed, NULL, 256);

    /* Generate the shared signing key once */
    if (!thrc_keygen(&vk, sk, 2, 3, par))
        return 1;

    pk_len = thrc_encode_vk(pk_bytes, &vk, par);

    if (!pk_len)
        return 1;

    sha3_256(fingerprint, pk_bytes, pk_len);

    printf("Main KeyGen: PASS (2-of-3)\n");
    printf("Public key fingerprint: ");

    for (int i = 0; i < 32; i++)
        printf("%02x", fingerprint[i]);

    printf("\n");

    /* Separate key only for negative testing */
    if (!thrc_keygen(
        &wrong_vk, wrong_sk, 2, 3, par))
        return 1;

    const int64_t groups[4][3] = {
        {0, 1, 0},
        {0, 2, 0},
        {1, 2, 0},
        {0, 1, 2}
    };

    const char *names[] = {
        "A+B", "A+C", "B+C", "A+B+C"
    };

    int passed = 0;
    int failed = 0;

    for (int g = 0; g < 4; g++) {
        int group_pass = 0;
        int n = g == 3 ? 3 : 2;

        for (int i = 1; i <= 10; i++) {
            printf("\n[%s] Run %d/10\n",
                   names[g], i);

            if (sign_test(groups[g], n, msg)) {
                passed++;
                group_pass++;
                printf("RESULT: PASS\n");
            } else {
                failed++;
                printf("RESULT: FAIL\n");
            }
        }

        printf("GROUP %s: %d/10 PASS\n",
               names[g], group_pass);
    }

    printf("\n===== Same Key Summary =====\n");
    printf("Main signing keys generated: 1\n");
    printf("Total tests: %d\n", passed + failed);
    printf("PASS: %d\n", passed);
    printf("FAIL: %d\n", failed);

    return failed ? 1 : 0;
}
