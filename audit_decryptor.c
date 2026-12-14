#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

#define AES_KEY_LEN 32
#define AES_IV_LEN 12
#define AES_TAG_LEN 16

// Structure to match the client's encrypted log entry format
typedef struct {
    unsigned char ciphertext[512];
    unsigned char iv[AES_IV_LEN];
    unsigned char tag[AES_TAG_LEN];
    int ciphertext_len;
} LogEntry;

// --- MODULE 1: AES-GCM DECRYPTION ---
int decrypt_log_entry(unsigned char *ciphertext, int ciphertext_len, 
                      unsigned char *tag, unsigned char *iv, 
                      unsigned char *key, unsigned char *plaintext) {
    EVP_CIPHER_CTX *ctx;
    int len;
    int plaintext_len;

    if (!(ctx = EVP_CIPHER_CTX_new())) return -1;

    // Initialize Decryption
    if (!EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL)) return -1;
    if (!EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv)) return -1;

    // Provide the ciphertext
    if (!EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len)) return -1;
    plaintext_len = len;

    // Set the expected tag value (Integrity Check)
    if (!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, AES_TAG_LEN, tag)) return -1;

    // Finalize: This is where the integrity check happens. 
    // If the log was tampered with, this will return <= 0.
    if (EVP_DecryptFinal_ex(ctx, plaintext + len, &len) <= 0) {
        EVP_CIPHER_CTX_free(ctx);
        return -1; // INTEGRITY FAILURE
    }
    plaintext_len += len;

    EVP_CIPHER_CTX_free(ctx);
    return plaintext_len;
}

// --- MODULE 2: AUDIT DISPLAY ---
void process_audit_logs(const char *filename, unsigned char *key) {
    FILE *fp = fopen(filename, "rb");
    if (!fp) {
        perror("Error opening log file");
        return;
    }

    printf("--- SCC AUDIT LOG REPORT ---\n");
    printf("----------------------------\n");

    // In a production implementation, you would loop through the file 
    // reading individual LogEntry structures.
    // For this demonstration, we assume the file contains serialized LogEntry structs.
    
    LogEntry entry;
    while (fread(&entry, sizeof(LogEntry), 1, fp) == 1) {
        unsigned char decrypted_text[512] = {0};
        
        int result = decrypt_log_entry(entry.ciphertext, entry.ciphertext_len, 
                                      entry.tag, entry.iv, key, decrypted_text);

        if (result > 0) {
            printf("[VALID ENTRY] %s", decrypted_text);
        } else {
            printf("[!!! ALERT !!!] Tampered or Invalid Log Entry Detected!\n");
        }
    }

    fclose(fp);
    printf("----------------------------\n");
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s <audit_log_file>\n", argv[0]);
        return 1;
    }

    // This MUST match the ADMIN_AUDIT_KEY used in the client (exactly 32 bytes)
    unsigned char admin_key[AES_KEY_LEN] = "ADMIN_AUDIT_KEY_0123456789012345";

    process_audit_logs(argv[1], admin_key);

    return 0;
}