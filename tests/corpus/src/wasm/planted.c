// Digests written out for WebAssembly, without any library. Which of them are in
// a module is said when it is built.
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

#define TURN32(x, n) ((x) >> (n) | (x) << (32 - (n)))
#define TURN64(x, n) ((x) >> (n) | (x) << (64 - (n)))
#define OFFER(name) __attribute__((export_name(name)))

u64 block[25];

OFFER("block") void *place(void) { return block; }

#ifdef MD5
static u32 md5[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};

// The first of the four rounds. Its numbers are in the code, not in a table.
OFFER(MD5) void md5_transform(void) {
	const u32 *in = (const u32 *)block;
	u32 a = md5[0], b = md5[1], c = md5[2], d = md5[3];
#define STEP(a, b, c, d, i, n, k) \
	a += (d ^ (b & (c ^ d))) + in[i] + k, a = TURN32(a, 32 - n) + b
	STEP(a, b, c, d, 0, 7, 0xd76aa478);
	STEP(d, a, b, c, 1, 12, 0xe8c7b756);
	STEP(c, d, a, b, 2, 17, 0x242070db);
	STEP(b, c, d, a, 3, 22, 0xc1bdceee);
	STEP(a, b, c, d, 4, 7, 0xf57c0faf);
	STEP(d, a, b, c, 5, 12, 0x4787c62a);
	STEP(c, d, a, b, 6, 17, 0xa8304613);
	STEP(b, c, d, a, 7, 22, 0xfd469501);
	md5[0] += a, md5[1] += b, md5[2] += c, md5[3] += d;
}
#endif

#ifdef SHA256
static const u32 rounds[16] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
};
static u32 sha256[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
			0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

// The rounds that need no longer message.
OFFER(SHA256) void sha256_transform(void) {
	const u32 *in = (const u32 *)block;
	u32 *s = sha256;
	for (int i = 0; i < 16; i++) {
		u32 one = s[7] + (TURN32(s[4], 6) ^ TURN32(s[4], 11) ^ TURN32(s[4], 25)) +
			  ((s[4] & s[5]) ^ (~s[4] & s[6])) + rounds[i] + in[i];
		u32 two = (TURN32(s[0], 2) ^ TURN32(s[0], 13) ^ TURN32(s[0], 22)) +
			  ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
		for (int at = 7; at > 0; at--)
			s[at] = s[at - 1];
		s[4] += one;
		s[0] = one + two;
	}
}
#endif

#ifdef KECCAK
static const u64 mixed[24] = {
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};
static const u8 turns[24] = {1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
			     27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44};
static const u8 places[24] = {10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
			      15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1};

OFFER(KECCAK) void permute(void) {
	u64 row[5], *s = block;
	for (int round = 0; round < 24; round++) {
		for (int x = 0; x < 5; x++)
			row[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
		for (int x = 0; x < 5; x++)
			for (int y = 0; y < 25; y += 5)
				s[y + x] ^= row[(x + 4) % 5] ^ TURN64(row[(x + 1) % 5], 63);
		u64 kept = s[1];
		for (int at = 0; at < 24; at++) {
			u64 next = s[places[at]];
			s[places[at]] = TURN64(kept, 64 - turns[at]);
			kept = next;
		}
		for (int y = 0; y < 25; y += 5) {
			for (int x = 0; x < 5; x++)
				row[x] = s[y + x];
			for (int x = 0; x < 5; x++)
				s[y + x] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5]);
		}
		s[0] ^= mixed[round];
	}
}
#endif

#ifdef OPENSSL
// What a module that is linked to others takes from OpenSSL.
extern const void *EVP_aes_256_gcm(void);
extern int EVP_EncryptInit_ex(void *, const void *, void *, const u8 *, const u8 *);

OFFER("seal") int seal(void *context, const u8 *key, const u8 *nonce) {
	return EVP_EncryptInit_ex(context, EVP_aes_256_gcm(), 0, key, nonce);
}
#endif

#ifdef CLEAN
// The checksum of zip, which protects from nobody.
OFFER("crc32") u32 crc32(int length) {
	u32 sum = ~0u;
	for (int at = 0; at < length; at++) {
		sum ^= ((const u8 *)block)[at];
		for (int bit = 0; bit < 8; bit++)
			sum = sum >> 1 ^ (0xedb88320 & -(sum & 1));
	}
	return ~sum;
}
#endif
