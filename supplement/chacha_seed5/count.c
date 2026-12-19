/* Eight independent five-round ChaCha permutation tests per vector. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t Vec __attribute__((vector_size(32)));
typedef Vec State[16];

static const uint32_t delta[16] = {[12] = 0x00008008};
static const uint32_t nabla[16] = {
    [0] = 0x00000800, [3] = 0x00040044, [4] = 0x04040040, [7] = 0x22220262,
    [8] = 0x80080000, [11] = 0xc4404400, [12] = 0x00080000, [15] = 0x44004400
};

static inline Vec rotate(Vec x, unsigned shift) {
    return (x << shift) | (x >> (32 - shift));
}

static inline void apply_group(State s, int a, int b, int c, int d, int inverse) {
    if (!inverse) {
        s[a] += s[b]; s[d] = rotate(s[d] ^ s[a], 16);
        s[c] += s[d]; s[b] = rotate(s[b] ^ s[c], 12);
        s[a] += s[b]; s[d] = rotate(s[d] ^ s[a], 8);
        s[c] += s[d]; s[b] = rotate(s[b] ^ s[c], 7);
    } else {
        s[b] = rotate(s[b], 25) ^ s[c]; s[c] -= s[d];
        s[d] = rotate(s[d], 24) ^ s[a]; s[a] -= s[b];
        s[b] = rotate(s[b], 20) ^ s[c]; s[c] -= s[d];
        s[d] = rotate(s[d], 16) ^ s[a]; s[a] -= s[b];
    }
}

static void permute(State s, int inverse) {
    for (int i = 0; i < 5; ++i) {
        int diagonal = (inverse ? 4 - i : i) & 1;
        for (int a = 0; a < 4; ++a) {
            apply_group(s, a, 4 + ((a + diagonal) & 3),
                        8 + ((a + 2 * diagonal) & 3),
                        12 + ((a + 3 * diagonal) & 3), inverse);
        }
    }
}

static uint64_t splitmix(uint64_t index) {
    uint64_t z = index + UINT64_C(0x9e3779b97f4a7c15);
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static uint64_t next(uint64_t state[4]) {
    uint64_t v = state[1] * 5;
    uint64_t result = ((v << 7) | (v >> 57)) * 9;
    uint64_t carry = state[1] << 17;
    state[2] ^= state[0]; state[3] ^= state[1];
    state[1] ^= state[2]; state[0] ^= state[3];
    state[2] ^= carry;
    state[3] = (state[3] << 45) | (state[3] >> 19);
    return result;
}

static void dump(State state, unsigned lane) {
    for (size_t word = 0; word < 16; ++word) printf("%08" PRIx32, state[word][lane]);
}

int main(int argc, char **argv) {
    static const uint32_t constants[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    if (argc != 4 || (strcmp(argv[3], "uniform") && strcmp(argv[3], "ietf-input"))) {
        fprintf(stderr, "usage: %s TRIAL_COUNT SEED {uniform|ietf-input}\n", argv[0]);
        return 2;
    }
    uint64_t trials = strtoull(argv[1], NULL, 10);
    uint64_t seed = strtoull(argv[2], NULL, 10);
    if (!trials || trials % 8) return 2;
    int ietf = !strcmp(argv[3], "ietf-input");
    uint64_t rng[4];
    for (size_t word = 0; word < 4; ++word) rng[word] = splitmix(seed * 4 + word);
    uint64_t full = 0, distinct = 0, same_prefix = 0;
    for (uint64_t offset = 0; offset < trials; offset += 8) {
        State input, encrypted, shifted;
        for (size_t word = 0; word < 16; ++word) {
            for (size_t lane = 0; lane < 8; lane += 2) {
                uint64_t bits = next(rng);
                input[word][lane] = ietf && word < 4 ? constants[word] : (uint32_t)bits;
                input[word][lane + 1] = ietf && word < 4 ? constants[word] : (uint32_t)(bits >> 32);
            }
            encrypted[word] = input[word];
            shifted[word] = input[word] ^ delta[word];
        }
        permute(encrypted, 0);
        permute(shifted, 0);
        if (!offset) {
            State restored;
            memcpy(restored, encrypted, sizeof restored);
            permute(restored, 1);
            if (memcmp(restored, input, sizeof restored)) return 3;
            printf("{\"first_input\":\""); dump(input, 0);
            printf("\",\"first_encrypted\":\""); dump(encrypted, 0);
            printf("\",");
        }
        for (size_t word = 0; word < 16; ++word) {
            encrypted[word] ^= nabla[word];
            shifted[word] ^= nabla[word];
        }
        permute(encrypted, 1);
        permute(shifted, 1);
        Vec miss = {0}, same_a = {0}, same_b = {0}, prefix = {0};
        for (size_t word = 0; word < 16; ++word) {
            Vec diff = input[word] ^ encrypted[word];
            miss |= encrypted[word] ^ shifted[word] ^ delta[word];
            same_a |= diff;
            same_b |= diff ^ delta[word];
            if (word < 12) prefix |= diff;
        }
        for (size_t lane = 0; lane < 8; ++lane) {
            if (miss[lane]) continue;
            ++full;
            if (same_a[lane] && same_b[lane]) {
                ++distinct;
                if (!prefix[lane]) ++same_prefix;
            }
        }
    }
    printf("\"scope\":\"%s\",\"trials\":%" PRIu64 ",\"seed\":%" PRIu64
           ",\"full_hits\":%" PRIu64 ",\"distinct_hits\":%" PRIu64
           ",\"distinct_same_prefix_hits\":%" PRIu64 "}\n",
           argv[3], trials, seed, full, distinct, same_prefix);
    return 0;
}
