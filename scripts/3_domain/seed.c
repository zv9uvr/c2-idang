// 공유 키 seed 2^32 전수: key = T ^ seed (dword 5개), RC4 키스트림 10B == KS 이면 출력
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "seed_ks.h"
static const uint32_t T[5] = {0x9446495f, 0x9580140f, 0xdd851bf9, 0x627f9296, 0xe43fc7f7};
int main(void) {
    #pragma omp parallel for schedule(dynamic, 1<<16)
    for (long long mm = 0; mm < 0x100000000LL; mm++) {
        uint32_t m = (uint32_t)mm; unsigned char key[20], S[256]; int i, j = 0;
        for (i = 0; i < 5; i++) { uint32_t v = T[i] ^ m; memcpy(key + 4*i, &v, 4); }
        for (i = 0; i < 256; i++) S[i] = (unsigned char)i;
        for (i = 0; i < 256; i++) { j = (j + S[i] + key[i % 20]) & 0xff; unsigned char t = S[i]; S[i] = S[j]; S[j] = t; }
        int a = 0, b = 0, k;
        for (k = 0; k < 10; k++) {
            a = (a + 1) & 0xff; b = (b + S[a]) & 0xff; unsigned char t = S[a]; S[a] = S[b]; S[b] = t;
            if (S[(S[a] + S[b]) & 0xff] != KS[k]) break;
        }
        if (k == 10) { printf("[SEED] %#010x\n", m); fflush(stdout); }
        if ((m & 0x0fffffff) == 0) { fprintf(stderr, "  ... %08x\n", m); }
    }
    fprintf(stderr, "done\n");
    return 0;
}
