/*
 * spu_encdec.c — decrypt SPU isolated-loader images (OpenSSL AES-128) and
 * forge MAC-valid ones back, with the 32-byte key+IV supplied on the
 * command line.
 *
 * Build:  cc -O2 -o spu_encdec spu_encdec.c -lcrypto
 * Run:    ./spu_encdec -d <image> --rootkey <64 hex chars>
 *         ./spu_encdec -d bootldr_strip --rootkey 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
 *         -> writes <image>.dec
 *
 * Encrypt (forge a MAC-valid image from a plaintext body):
 *         ./spu_encdec -e <plaintext> --rootkey <64hex> \
 *                          --revid <24hex> --persid <24hex> [--rand <32hex>]
 *         -> writes <plaintext>.enc
 *
 * Forged header layout:
 *   [0x0:0x4]    body block count (derived from the plaintext length)
 *   [0x4:0x10]   --revid  (block0 suffix, also the AES-CTR suffix)
 *   [0x10:0x14]  body block count (mirror; the ROM reads N from here)
 *   [0x14:0x20]  --persid (block1 suffix)
 *   [0x20:0x30]  --rand (block2 "magic" seed); omit or give no value = random
 *   [0x30:0x40]  MAC tag (computed)
 */

#define OPENSSL_SUPPRESS_DEPRECATED

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <openssl/aes.h>

/* ------------------------------------------------------------------ */
/* helpers                                                            */
/* ------------------------------------------------------------------ */

static void xor16(uint8_t d[16], const uint8_t a[16], const uint8_t b[16]) {
    for (int i = 0; i < 16; i++) d[i] = a[i] ^ b[i];
}

static void printhex(const char *pfx, const uint8_t *b, int n) {
    printf("%s", pfx);
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

static int hexnyb(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* parse exactly 2n hex chars into n bytes; return 0 on success */
static int parse_hexn(const char *s, uint8_t *out, int n) {
    if (!s || strlen(s) != (size_t)(2 * n)) return -1;
    for (int i = 0; i < n; i++) {
        int hi = hexnyb(s[2*i]), lo = hexnyb(s[2*i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* parse exactly 64 hex chars into 32 bytes; return 0 on success */
static int parse_key_hex(const char *s, uint8_t out[32]) {
    return parse_hexn(s, out, 32);
}

/* thin wrapper: one AES-128 block encrypt via the standard OpenSSL API */
static void aes128_enc(const AES_KEY *rk, const uint8_t in[16], uint8_t out[16]) {
    AES_encrypt(in, out, rk);
}

static void usage(const char *prog) {
    fprintf(stderr,
        "usage: %s -d <image> --rootkey <64hex>\n"
        "       %s -e <plaintext> --rootkey <64hex> --revid <24hex>\n"
        "                       --persid <24hex> [--rand [<32hex>]]\n"
        "\n"
        "decrypt (-d): --rootkey is the 32-byte ch66 key+IV: [0..15]=IV, [16..31]=KEY\n"
        "             writes the decrypted body to <image>.dec; exit 0 iff the MAC passes\n"
        "\n"
        "encrypt (-e): forge a MAC-valid image -> <plaintext>.enc from a plaintext body\n"
        "             (must be a multiple of 16 bytes)\n"
        "  --rootkey <64hex>  ch66 key+IV: [0..15]=IV, [16..31]=KEY (the working key\n"
        "                     is derived from block2, so it matches the seed)\n"
        "  --revid  <24hex>   image bytes [0x4:0x10]   (block0 suffix = CTR suffix)\n"
        "  --persid <24hex>   image bytes [0x14:0x20]  (block1 suffix)\n"
        "  --rand [<32hex>]   image bytes [0x20:0x30]  (block2 magic);\n"
        "                     no --rand, or --rand with no value -> random\n"
        "\n"
        "bytes [0x0:0x4] are the body block count, [0x30:0x40] is the computed MAC tag\n",
        prog, prog);
}

/* ------------------------------------------------------------------ */
/* encrypt mode: forge a MAC-valid image from a plaintext body        */
/* ------------------------------------------------------------------ */

static int rand16(uint8_t out[16]) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    int ok = (fread(out, 1, 16, f) == 16);
    fclose(f);
    return ok ? 0 : -1;
}

static int encrypt_mode(const char *prog, int argc, char **argv) {
    const char *ptpath = NULL, *rootkeyhex = NULL, *revidhex = NULL,
              *persidhex = NULL, *randhex = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--rootkey") == 0) {
            if (++i >= argc) { fprintf(stderr, "--rootkey needs a value\n"); return 1; }
            rootkeyhex = argv[i];
        } else if (strcmp(argv[i], "--revid") == 0) {
            if (++i >= argc) { fprintf(stderr, "--revid needs a value\n"); return 1; }
            revidhex = argv[i];
        } else if (strcmp(argv[i], "--persid") == 0) {
            if (++i >= argc) { fprintf(stderr, "--persid needs a value\n"); return 1; }
            persidhex = argv[i];
        } else if (strcmp(argv[i], "--rand") == 0) {
            /* optional value: explicit block2 if given, random otherwise */
            if (i + 1 < argc && argv[i + 1][0] != '-')
                randhex = argv[++i];
        } else if (argv[i][0] == '-' && argv[i][1] != '\0') {
            fprintf(stderr, "unknown option \"%s\"\n", argv[i]);
            usage(prog);
            return 1;
        } else if (!ptpath) {
            ptpath = argv[i];
        } else {
            fprintf(stderr, "unexpected extra argument \"%s\"\n", argv[i]);
            usage(prog);
            return 1;
        }
    }
    if (!ptpath || !rootkeyhex || !revidhex || !persidhex) {
        fprintf(stderr, "-e needs <plaintext> --rootkey --revid --persid\n");
        usage(prog);
        return 1;
    }
    uint8_t keyiv[32], revid[12], persid[12], blk2[16];
    if (parse_key_hex(rootkeyhex, keyiv) != 0) {
        fprintf(stderr, "--rootkey must be exactly 64 hex characters (32 bytes), got \"%s\"\n", rootkeyhex);
        return 1;
    }
    if (parse_hexn(revidhex, revid, 12) != 0) {
        fprintf(stderr, "--revid (image[0x4:0x10]) must be exactly 24 hex characters (12 bytes)\n");
        return 1;
    }
    if (parse_hexn(persidhex, persid, 12) != 0) {
        fprintf(stderr, "--persid (image[0x14:0x20]) must be exactly 24 hex characters (12 bytes)\n");
        return 1;
    }
    int blk2_random = 0;
    if (randhex) {
        if (parse_hexn(randhex, blk2, 16) != 0) {
            fprintf(stderr, "--rand (image[0x20:0x30]) must be exactly 32 hex characters (16 bytes)\n");
            return 1;
        }
    } else {
        if (rand16(blk2) != 0) { fprintf(stderr, "cannot read /dev/urandom\n"); return 1; }
        blk2_random = 1;
    }
    uint8_t iv[16], key[16];
    memcpy(iv,  keyiv, 16);
    memcpy(key, keyiv + 16, 16);

    /* load plaintext body */
    FILE *fp = fopen(ptpath, "rb");
    if (!fp) { perror(ptpath); return 1; }
    fseek(fp, 0, SEEK_END); long body_len = ftell(fp); fseek(fp, 0, SEEK_SET);
    if (body_len < 0 || body_len % 16) {
        fprintf(stderr, "plaintext body must be a non-empty multiple of 16 bytes (%ld), pad it first\n", body_len);
        fclose(fp); return 1;
    }
    uint8_t *pt = malloc(body_len);
    if (!pt || fread(pt, 1, body_len, fp) != (size_t)body_len) { fprintf(stderr, "short read\n"); return 1; }
    fclose(fp);
    uint32_t N = (uint32_t)(body_len / 16);

    /* build the 64-byte header; block0 word 0 and block1 word 0 carry
       the block count (the ROM reads N from [0x10:0x14]) */
    uint8_t hdr[0x40];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = (uint8_t)(N >> 24); hdr[1] = (uint8_t)(N >> 16);
    hdr[2] = (uint8_t)(N >> 8);  hdr[3] = (uint8_t)N;
    memcpy(hdr + 0x04, revid, 12);                       /* [0x4:0x10]   --revid */
    hdr[0x10] = (uint8_t)(N >> 24); hdr[0x11] = (uint8_t)(N >> 16);
    hdr[0x12] = (uint8_t)(N >> 8);  hdr[0x13] = (uint8_t)N;
    memcpy(hdr + 0x14, persid, 12);                      /* [0x14:0x20]  --persid */
    memcpy(hdr + 0x20, blk2, 16);                       /* [0x20:0x30] --rand/random */

    printf("plaintext: %s (%ld bytes), body blocks N = %u\n", ptpath, body_len, N);
    printhex("IV   = ", iv, 16);
    printhex("KEY  = ", key, 16);
    printhex("blk2 = ", blk2, 16);
    if (blk2_random) printf("       (random; record it -- the working key is bound to it)\n");

    /* ---- stage 2: working key = AES_KEY(block2 ^ IV) ---- */
    AES_KEY ck, nk;
    AES_set_encrypt_key(key, 128, &ck);
    uint8_t tmp[16], c2[16];
    xor16(tmp, hdr + 0x20, iv);
    aes128_enc(&ck, tmp, c2);
    AES_set_encrypt_key(c2, 128, &nk);
    printhex("C2   = working key = ", c2, 16);

    /* ---- stage 3: MAC chain over header blocks 0..2, IV = 0 ---- */
    uint8_t chain[16] = {0};
    for (int b = 0; b < 3; b++) {
        xor16(tmp, hdr + 16 * b, chain);
        aes128_enc(&nk, tmp, chain);
    }

    /* ---- stage 4: AES-CTR encrypt body + CBC-MAC over plaintext ----
       counter DECREMENTS N, N-1, ..., 1; suffix = block0[4..16] */
    uint8_t *ct = malloc(body_len);
    if (!ct) { fprintf(stderr, "out of memory\n"); return 1; }
    uint8_t ctr[16], stream[16];
    memcpy(ctr + 4, hdr + 4, 12);
    for (uint32_t i = 0; i < N; i++) {
        uint32_t count = N - i;
        ctr[0] = (uint8_t)(count >> 24);
        ctr[1] = (uint8_t)(count >> 16);
        ctr[2] = (uint8_t)(count >> 8);
        ctr[3] = (uint8_t)(count);
        aes128_enc(&nk, ctr, stream);
        xor16(ct + 16 * i, pt + 16 * i, stream);
        xor16(tmp, pt + 16 * i, chain);               /* MAC over plaintext */
        aes128_enc(&nk, tmp, chain);
    }

    /* ---- stage 5: stored tag = chain ^ AES_newkey(ctr_0), ctr_0 = 0 || suffix */
    ctr[0] = ctr[1] = ctr[2] = ctr[3] = 0;
    aes128_enc(&nk, ctr, stream);
    uint8_t tag[16];
    xor16(tag, chain, stream);
    memcpy(hdr + 0x30, tag, 16);                       /* [0x30:0x40] computed */
    printhex("tag  = block3 = ", tag, 16);

    char outpath[1024];
    snprintf(outpath, sizeof outpath, "%s.enc", ptpath);
    FILE *of = fopen(outpath, "wb");
    if (!of) { perror(outpath); return 1; }
    if (fwrite(hdr, 1, sizeof hdr, of) != sizeof hdr ||
        fwrite(ct, 1, body_len, of) != (size_t)body_len) {
        fprintf(stderr, "short write to %s\n", outpath);
        fclose(of); return 1;
    }
    fclose(of);
    printf("forged image (%ld bytes) -> %s\n", (long)(sizeof hdr + body_len), outpath);

    free(pt);
    free(ct);
    return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

static int decrypt_mode(const char *prog, int argc, char **argv) {
    const char *imgpath = NULL, *keyhex = NULL;
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--rootkey") == 0) {
            if (++i >= argc) { fprintf(stderr, "--rootkey needs a value\n"); return 1; }
            keyhex = argv[i];
        } else if (argv[i][0] == '-' && argv[i][1] != '\0') {
            fprintf(stderr, "unknown option \"%s\"\n", argv[i]);
            usage(prog);
            return 1;
        } else if (!imgpath) {
            imgpath = argv[i];
        } else {
            fprintf(stderr, "unexpected extra argument \"%s\"\n", argv[i]);
            usage(prog);
            return 1;
        }
    }
    if (!imgpath || !keyhex) {
        fprintf(stderr, "-d needs <image> --rootkey <64hex>\n");
        usage(prog);
        return 1;
    }

    uint8_t keyiv[32];
    if (parse_key_hex(keyhex, keyiv) != 0) {
        fprintf(stderr, "--rootkey must be exactly 64 hex characters (32 bytes), got \"%s\"\n", keyhex);
        return 1;
    }
    uint8_t iv[16], key[16];
    memcpy(iv,  keyiv, 16);
    memcpy(key, keyiv + 16, 16);

    /* load image */
    FILE *fp = fopen(imgpath, "rb");
    if (!fp) { perror(imgpath); return 1; }
    fseek(fp, 0, SEEK_END); long sz = ftell(fp); fseek(fp, 0, SEEK_SET);
    uint8_t *img = malloc(sz);
    if (fread(img, 1, sz, fp) != (size_t)sz) { fprintf(stderr, "short read\n"); return 1; }
    fclose(fp);
    if (sz < 0x40 + 16) { fprintf(stderr, "image too small\n"); return 1; }

    uint8_t *hdr0 = img + 0x00; //block0
    uint8_t *hdr1 = img + 0x10; //block1
    uint8_t *hdr2 = img + 0x20; //block2
    uint8_t *hdr3 = img + 0x30; //block3
    uint8_t *body = img + 0x40;
    long body_len = sz - 0x40;

    uint32_t N = ((uint32_t)hdr1[0] << 24) | ((uint32_t)hdr1[1] << 16) |
                 ((uint32_t)hdr1[2] << 8) | (uint32_t)hdr1[3];

    printf("image: %s (%ld bytes), body blocks N = %u\n", imgpath, sz, N);
    printhex("IV  = ", iv, 16);
    printhex("KEY = ", key, 16);

    /* ---- stage 2: C2 = AES_KEY(block2 ^ IV) -> session key ---- */
    AES_KEY ck;
    AES_set_encrypt_key(key, 128, &ck);
    uint8_t tmp[16], c2[16];
    xor16(tmp, hdr2, iv);
    aes128_enc(&ck, tmp, c2);
    printhex("C2  = AES_KEY(block2^IV) = newkey = ", c2, 16);

    /* ---- stage 3: MAC_init = CBC-MAC_newkey(block0,block1,block2), IV=0 ---- */
    AES_KEY nk;
    AES_set_encrypt_key(c2, 128, &nk);
    uint8_t chain[16] = {0};
    const uint8_t *blk[3] = {hdr0, hdr1, hdr2};
    for (int i = 0; i < 3; i++) {
        xor16(tmp, blk[i], chain);
        aes128_enc(&nk, tmp, chain);
    }
    uint8_t mac_init[16];
    memcpy(mac_init, chain, 16);
    printhex("MAC_init (header CBC-MAC) = ", mac_init, 16);

    /* ---- stage 4: AES-CTR decrypt body + CBC-MAC over plaintext ---- */
    if ((long)N * 16 > body_len)
        fprintf(stderr, "warning: N=%u blocks exceeds body (%ld bytes); clamping\n", N, body_len);
    long nproc = (long)N * 16 <= body_len ? N : body_len / 16;
    uint8_t *plain = malloc((long)nproc * 16);
    memcpy(chain, mac_init, 16);
    uint8_t ctr[16], stream[16], pt[16];
    memcpy(ctr + 4, hdr0 + 4, 12);                 /* counter suffix (constant) */
    for (uint32_t i = 0; i < (uint32_t)nproc; i++) {
        uint32_t count = N - i;                    /* counter DECREMENTS: N, N-1, ..., 1 */
        ctr[0] = (uint8_t)(count >> 24);
        ctr[1] = (uint8_t)(count >> 16);
        ctr[2] = (uint8_t)(count >> 8);
        ctr[3] = (uint8_t)(count);
        aes128_enc(&nk, ctr, stream);              /* keystream */
        xor16(pt, stream, body + 16 * i);          /* plaintext block i */
        memcpy(plain + 16 * i, pt, 16);
        xor16(tmp, pt, chain);                     /* CBC-MAC over plaintext */
        aes128_enc(&nk, tmp, chain);
    }
    printhex("CBC-MAC over plaintext (chain) = ", chain, 16);

    /* ---- stage 5: integrity check (ROM form: block3 ^ AES(ctr0) == chain) ----
       The ROM computes $14 = block3 ^ AES_newkey(ctr_0) and compares it to
       $15 = chain (ceqb $14,$15 @0x390).  We mirror that exactly: "expected"
       is what chain should be, derived from the stored block3. */
    ctr[0] = ctr[1] = ctr[2] = ctr[3] = 0;        /* ctr_0 = [0] || block0[4..16] */
    aes128_enc(&nk, ctr, stream);
    uint8_t expected[16];
    xor16(expected, hdr3, stream);                   /* expected chain = block3 ^ AES(ctr0) */
    printhex("expected = block3^AES(ctr0) = ", expected, 16);
    printhex("chain    (computed CBC-MAC) = ", chain, 16);
    printhex("block3   (stored MAC)       = ", hdr3, 16);
    int ok = (memcmp(expected, chain, 16) == 0);
    printf("MAC check: %s\n", ok ? "PASS (expected == chain; key is correct)"
                                 : "FAIL (expected != chain; wrong key / tampered)");

    /* write decrypted body */
    char outpath[1024];
    snprintf(outpath, sizeof outpath, "%s.dec", imgpath);
    FILE *of = fopen(outpath, "wb");
    if (!of) { perror(outpath); return 1; }
    fwrite(plain, 1, (long)nproc * 16, of);
    fclose(of);
    printf("decrypted body (%ld bytes) -> %s\n", (long)nproc * 16, outpath);

    free(plain);
    free(img);
    return ok ? 0 : 2;
}

int main(int argc, char **argv) {
    if (argc >= 2) {
        if (strcmp(argv[1], "-e") == 0 || strcmp(argv[1], "--encrypt") == 0)
            return encrypt_mode(argv[0], argc - 2, argv + 2);
        if (strcmp(argv[1], "-d") == 0 || strcmp(argv[1], "--decrypt") == 0)
            return decrypt_mode(argv[0], argc - 2, argv + 2);
    }
    usage(argv[0]);
    return 1;
}