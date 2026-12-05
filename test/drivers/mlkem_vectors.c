/* Reads commands from stdin and answers with hex, for cross-checking
 * pqembed's ML-KEM against another implementation (test/mlkem/xcheck_test.go).
 *   keygen LEVEL SEED64          -> EK
 *   encaps LEVEL EK COINS32       -> CT SS
 *   decaps LEVEL SEED64 CT        -> SS   (dk regenerated from the seed)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pqembed/mlkem.h"

static unsigned char *unhex(const char *s, size_t *n)
{
    size_t l = strlen(s) / 2, i;
    unsigned char *b = malloc(l + 1);
    for (i = 0; i < l; i++) {
        unsigned int v;
        sscanf(s + 2 * i, "%2x", &v);
        b[i] = (unsigned char) v;
    }
    *n = l;
    return b;
}

static void hex(const unsigned char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
}

int main(void)
{
    static char line[20000];
    while (fgets(line, sizeof line, stdin)) {
        char cmd[16], a[8000], b[8000];
        int level, k = sscanf(line, "%15s %d %7999s %7999s", cmd, &level, a, b);
        size_t na, nb;
        unsigned char ek[1568], dk[3168], ct[1568], ss[32];
        size_t ekl = level == 768 ? 1184 : 1568, ctl = level == 768 ? 1088 : 1568;
        int rc;
        if (k < 3) continue;
        unsigned char *pa = unhex(a, &na), *pb = k > 3 ? unhex(b, &nb) : NULL;
        if (!strcmp(cmd, "keygen")) {
            rc = level == 768 ? pqembed_mlkem768_keypair(ek, dk, pa) : pqembed_mlkem1024_keypair(ek, dk, pa);
            printf("%d ", rc); hex(ek, ekl);
        } else if (!strcmp(cmd, "encaps")) {
            rc = level == 768 ? pqembed_mlkem768_encaps(ct, ss, pa, pb) : pqembed_mlkem1024_encaps(ct, ss, pa, pb);
            printf("%d ", rc); hex(ct, ctl); printf(" "); hex(ss, 32);
        } else if (!strcmp(cmd, "decaps")) {
            level == 768 ? pqembed_mlkem768_keypair(ek, dk, pa) : pqembed_mlkem1024_keypair(ek, dk, pa);
            rc = level == 768 ? pqembed_mlkem768_decaps(ss, pb, dk) : pqembed_mlkem1024_decaps(ss, pb, dk);
            printf("%d ", rc); hex(ss, 32);
        }
        printf("\n");
        fflush(stdout);
        free(pa); free(pb);
    }
    return 0;
}
