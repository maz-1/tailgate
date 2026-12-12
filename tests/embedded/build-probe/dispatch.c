// Include the generated TU so that the static hook sites are tested directly.
#include "kem_mlkem768_ref_patched.c"

static int enabled;

int TailgateRvvAvailable(void) { return enabled; }
void TailgateMlKemNttRvv(int16_t* p) { p[0] = 123; }
void TailgateMlKemInvNttRvv(int16_t* p) { p[0] = 456; }

int main(void)
{
    // Transforming the constant 1 gives 128 unit polynomials. The inverse
    // returns 1 in Montgomery form. Neither test kernel may run on this path.
    poly r = {{1}};
    poly_ntt(&r);
    for (int i = 0; i < MLKEM768_N; ++i) {
        if (r.coeffs[i] != 1 - (i & 1)) {
            return 1;
        }
    }
    poly_invntt(&r);
    if ((r.coeffs[0] - 65536) % MLKEM768_Q != 0) {
        return 2;
    }
    enabled = 1;
    poly_ntt(&r);
    if (r.coeffs[0] != 123) {
        return 3;
    }
    poly_invntt(&r);
    if (r.coeffs[0] != 456) {
        return 4;
    }
    return 0;
}
