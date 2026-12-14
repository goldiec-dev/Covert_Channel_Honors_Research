#define _POSIX_C_SOURCE 200809L

/*
 * Build: cc -std=c11 -Wall -Wextra -O2 new.c -o timing_channel -lssl -lcrypto
 * Send: ./timing_channel send "hello"
 * Recv: ./timing_channel recv 5          (5 = plaintext length in bytes)
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

// JITTER_MS adds random variation to each delay so the timing pattern is not
// perfectly regular.
// Because the payload is AES-GCM encrypted, recovery must be bit-perfect:
// We therefore use a wide margin: a 0 is 100 +/- 20 ms and a 1 is 300 +/- 20 ms, with the decision
// threshold at 200 ms, so a 0 has ~80 ms of headroom before it crosses.
enum { PORT = 35000, SHORT_DELAY_MS = 100, LONG_DELAY_MS = 300, JITTER_MS = 20,
       THRESHOLD_MS = 200 };

// AES-256-GCM parameters and the pre-shared key for the timing channel.
// Demo key only: a real deployment would negotiate this (e.g. via the same
// ECDH handshake the storage channel uses) rather than hardcoding it.
enum { KEY_LEN = 32, IV_LEN = 12, TAG_LEN = 16, FRAME_OVERHEAD = IV_LEN + TAG_LEN };
static const unsigned char PSK[KEY_LEN] = "TimingChannelPreSharedKey_012345";

static void sleep_ms(long ms)
{
	struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
	while (nanosleep(&t, &t) == -1 && errno == EINTR) {}
}

static int open_socket(void)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) perror("socket");
	return fd;
}

static void address(struct sockaddr_in *a)
{
	memset(a, 0, sizeof(*a));
	a->sin_family = AF_INET;
	a->sin_port = htons(PORT);
	inet_pton(AF_INET, "127.0.0.1", &a->sin_addr);
}

// Encrypt pt into ct (ct must have room for pt_len bytes), filling iv and tag.
// Returns ciphertext length, or -1 on failure.
static int aes_gcm_encrypt(const unsigned char *pt, int pt_len,
			   unsigned char *iv, unsigned char *tag, unsigned char *ct)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int len, ct_len;
	if (!ctx) return -1;
	if (RAND_bytes(iv, IV_LEN) != 1 ||
	    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, PSK, iv) != 1 ||
	    EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len) != 1) {
		EVP_CIPHER_CTX_free(ctx); return -1;
	}
	ct_len = len;
	if (EVP_EncryptFinal_ex(ctx, ct + len, &len) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
	ct_len += len;
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag);
	EVP_CIPHER_CTX_free(ctx);
	return ct_len;
}

// Decrypt ct into pt, verifying tag. Returns plaintext length, or -1 if the
// integrity check fails (wrong key or tampered timing pattern).
static int aes_gcm_decrypt(const unsigned char *ct, int ct_len,
			   const unsigned char *iv, unsigned char *tag, unsigned char *pt)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int len, pt_len, ok;
	if (!ctx) return -1;
	if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, PSK, iv) != 1 ||
	    EVP_DecryptUpdate(ctx, pt, &len, ct, ct_len) != 1) {
		EVP_CIPHER_CTX_free(ctx); return -1;
	}
	pt_len = len;
	EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag);
	ok = EVP_DecryptFinal_ex(ctx, pt + len, &len);
	EVP_CIPHER_CTX_free(ctx);
	return ok > 0 ? pt_len + len : -1;
}

static int send_message(const char *text)
{
	int fd;
	struct sockaddr_in to;
	unsigned char packet = 0;
	size_t pt_len = strlen(text);

	// Encrypt, then build the wire frame [IV][TAG][CIPHERTEXT].
	unsigned char iv[IV_LEN], tag[TAG_LEN];
	unsigned char *ct = malloc(pt_len + 16);
	if (!ct) { perror("malloc"); return 1; }
	int ct_len = aes_gcm_encrypt((const unsigned char *)text, (int)pt_len, iv, tag, ct);
	if (ct_len < 0) { fprintf(stderr, "encryption failed\n"); free(ct); return 1; }

	size_t frame_len = (size_t)FRAME_OVERHEAD + (size_t)ct_len;
	unsigned char *frame = malloc(frame_len);
	if (!frame) { perror("malloc"); free(ct); return 1; }
	memcpy(frame, iv, IV_LEN);
	memcpy(frame + IV_LEN, tag, TAG_LEN);
	memcpy(frame + FRAME_OVERHEAD, ct, (size_t)ct_len);
	free(ct);

	fd = open_socket();
	if (fd < 0) { free(frame); return 1; }
	address(&to);

	/* Synchronization packet. */
	if (sendto(fd, &packet, 1, 0, (struct sockaddr *)&to, sizeof(to)) < 0) {
		perror("sendto"); close(fd); free(frame); return 1;
	}
	srand((unsigned)(time(NULL) ^ getpid()));
	for (size_t i = 0; i < frame_len; ++i) {
		unsigned char byte = frame[i];
		for (int bit = 7; bit >= 0; --bit) {
            // precise pausing from sender, with bounded random jitter
			long base = (byte & (1u << bit)) ? LONG_DELAY_MS : SHORT_DELAY_MS;
			long jitter = (rand() % (2 * JITTER_MS + 1)) - JITTER_MS;
			sleep_ms(base + jitter);
			if (sendto(fd, &packet, 1, 0, (struct sockaddr *)&to, sizeof(to)) < 0) {
				perror("sendto"); close(fd); free(frame); return 1;
			}
		}
	}
	close(fd);
	free(frame);
	return 0;
}

static int receive_message(size_t length)
{
	int fd = open_socket();
	struct sockaddr_in local;
	struct timespec previous, current, start;
	unsigned char packet;
	// We receive the whole encrypted frame (IV+TAG+ciphertext), then decrypt
	// it down to `length` plaintext bytes.
	size_t frame_len = length + FRAME_OVERHEAD;
	unsigned char *frame = calloc(frame_len, 1);
	unsigned char *out = calloc(length + 1, 1);
	if (fd < 0 || !frame || !out) { perror("receive setup"); free(frame); free(out); return 1; }
	address(&local);
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		perror("bind"); close(fd); free(frame); free(out); return 1;
	}
	if (recv(fd, &packet, 1, 0) < 0) { perror("recv"); close(fd); free(frame); free(out); return 1; }
    // precise measurement from receiver
	clock_gettime(CLOCK_MONOTONIC, &previous);
	start = previous;
	for (size_t i = 0; i < frame_len * 8; ++i) {
		if (recv(fd, &packet, 1, 0) < 0) { perror("recv"); close(fd); free(frame); free(out); return 1; }
		clock_gettime(CLOCK_MONOTONIC, &current);
		long ms = (current.tv_sec - previous.tv_sec) * 1000L +
			  (current.tv_nsec - previous.tv_nsec) / 1000000L;
        //handle network jitter by using THRESHOLD_MS to determine if the bit is a 1 or a 0
		frame[i / 8] = (unsigned char)((frame[i / 8] << 1) | (ms >= THRESHOLD_MS));
		previous = current;
	}
	double elapsed = (current.tv_sec - start.tv_sec) +
			 (current.tv_nsec - start.tv_nsec) / 1e9;

	// --- Decrypt and report telemetry ---
	unsigned char *iv = frame;
	unsigned char *tag = frame + IV_LEN;
	unsigned char *ct = frame + FRAME_OVERHEAD;
	int pt_len = aes_gcm_decrypt(ct, (int)length, iv, tag, out);

	printf("[*] Channel:              TIMING (UDP inter-packet delay)\n");
	printf("[*] Encryption:           AES-256-GCM (pre-shared key)\n");
	printf("[*] Frame received:       %zu bytes (IV+TAG+ciphertext)\n", frame_len);
	printf("[*] Bits clocked:         %zu\n", frame_len * 8);
	printf("[*] Transfer time:        %.2f s\n", elapsed);
	if (pt_len < 0) {
		printf("[!] Decryption/integrity check FAILED (wrong key or corrupted signal).\n");
		free(frame); free(out); close(fd);
		return 1;
	}
	out[pt_len] = '\0';
	printf("[*] Plaintext size:       %d bytes\n", pt_len);
	printf("[+] Recovered message:    \"%s\"\n", out);

	free(frame); free(out); close(fd);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 3 && strcmp(argv[1], "send") == 0) return send_message(argv[2]);
	if (argc == 3 && strcmp(argv[1], "recv") == 0) {
		char *end; unsigned long n = strtoul(argv[2], &end, 10);
		if (*argv[2] == '\0' || *end != '\0' || n > 4096) return 2;
		return receive_message((size_t)n);
	}
	fprintf(stderr, "Usage: %s send TEXT | recv LENGTH\n", argv[0]);
	return 2;
}
