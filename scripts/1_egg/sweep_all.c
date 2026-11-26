#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "targets_all.h"
static const uint32_t RAW[5] = {0xcf0b31d4, 0xc71f6de0, 0x00c62476, 0x59659351, 0xb56b2457};
int main(int argc, char **argv) {
    uint64_t start = argc > 1 ? strtoull(argv[1], 0, 0) : 0;
    uint64_t end   = argc > 2 ? strtoull(argv[2], 0, 0) : 0x100000000ULL;
    long long hits = 0;
    fprintf(stderr, "[i] NT=%d, range %#llx-%#llx\n", NT, (unsigned long long)start, (unsigned long long)end);
    #pragma omp parallel for schedule(dynamic, 65536) reduction(+:hits)
    for (long long mm = (long long)start; mm < (long long)end; mm++) {
        uint32_t m = (uint32_t)mm;
        unsigned char key[20], S[256], ks[6];
        for (int i = 0; i < 5; i++) { uint32_t v = RAW[i] ^ m; memcpy(key + 4*i, &v, 4); }
        for (int i = 0; i < 256; i++) S[i] = (unsigned char)i;
        unsigned j = 0;
        for (int i = 0; i < 256; i++) { j = (j + S[i] + key[i % 20]) & 0xff; unsigned char t = S[i]; S[i] = S[j]; S[j] = t; }
        unsigned a = 0; j = 0;
        for (int k = 0; k < 6; k++) { a = (a + 1) & 0xff; j = (j + S[a]) & 0xff; unsigned char t = S[a]; S[a] = S[j]; S[j] = t; ks[k] = S[(S[a] + S[j]) & 0xff]; }
        unsigned b = (ks[0] << 8) | ks[1];
        for (unsigned n = bstart[b]; n < bstart[b + 1]; n++) {
            if (memcmp(ks + 2, tks[n] + 2, 4) == 0) {
                #pragma omp critical
                { printf("[HIT] mask=0x%08x meta=%u win=%u egg@0x%x\n", m, tinfo[n][0], tinfo[n][1], tinfo[n][2]); fflush(stdout); }
                hits++;
            }
        }
        if ((m & 0x0fffffff) == 0) { fprintf(stderr, "  ... %08x\n", m); }
    }
    printf("done, hits=%lld\n", hits);
    return 0;
}
