/*
 ______     ___  __  ____                             _   
|  _ \ \   / / |/ / |  _ \  ___  ___ _ __ _   _ _ __ | |_ 
| |_) \ \ / /| ' /  | | | |/ _ \/ __| '__| | | | '_ \| __|
|  __/ \ V / | . \  | |_| |  __/ (__| |  | |_| | |_) | |_ 
|_|     \_/  |_|\_\ |____/ \___|\___|_|   \__, | .__/ \__|
                                          |___/|_|        

A small utility to decrypt 40-bit encrypted PVK files

(c) fG!, 2025, All rights reserved.
reverser@put.as - https://reverse.put.as

Real PVK files available from the APT Down - The North Korea Files leak
https://phrack.org/issues/72/7_md#article
https://ddosecrets.com/article/apt-down-the-north-korea-files

Reference blogpost: https://reverse.put.as/2025/08/24/rc4bruteforce/

Kudos to Saber + cyb0rg for this leak :-)

This program is free software: you can redistribute it and/or modify 
it under the terms of the GNU General Public License as published by 
the Free Software Foundation, either version 3 of the License, or 
(at your option) any later version.

This program is distributed in the hope that it will be useful, but 
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License 
for more details.

You should have received a copy of the GNU General Public License along 
with this program. If not, see <https://www.gnu.org/licenses/>.

*/

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <getopt.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <stdint.h>
#include <unistd.h>

#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonCryptor.h>

// OpenSSL version just for reference
#if 0
#include <openssl/evp.h>
#include <openssl/err.h>
#endif

#define ERROR_MSG(fmt, ...) fprintf(stderr, "[ERROR] " fmt " \n", ## __VA_ARGS__)
#define WARNING_MSG(fmt, ...) fprintf(stderr, "[WARNING] " fmt " \n", ## __VA_ARGS__)
#define OUTPUT_MSG(fmt, ...) fprintf(stdout, fmt, ## __VA_ARGS__)
#define DEBUG_MSG(fmt, ...) fprintf(stdout, "[DEBUG] " fmt "\n", ## __VA_ARGS__)

// from openssl
#define MS_PVKMAGIC             0xb0b5f11eL
#define MS_PUBLICKEYBLOB        0x6
#define MS_PRIVATEKEYBLOB       0x7

// little endian
struct pvk_header {
    uint32_t magic;     // always 0xb0b5f11eL
    uint32_t reserved;
    uint32_t key_type;
    uint32_t encrypted; // 1 - encrypted, 0 otherwise
    uint32_t salt_len;  // usually 16 bytes, 0 if not encrypted
    uint32_t key_len;
    // followed by the salt data
};

// https://techshelps.github.io/MSDN/CRYPTO/devdoc/live/crypto2/structs_7aya.htm
struct blob_header {
    uint8_t type;       // PUBLICKEYBLOB, PRIVATEKEYBLOB, SIMPLEBLOB
    uint8_t version;    // Version number of the key blob format. This currently must always have a value of "0x02".
    uint16_t reserved;
    uint32_t key_alg;   // Algorithm identifier for the key contained by the key blob. 
                        // Some examples are CALG_RSA_SIGN, CALG_RSA_KEYX, CALG_RC2, and CALG_RC4.
                        // https://learn.microsoft.com/en-us/windows/win32/seccrypto/alg-id
};

struct rsa_header {
    uint32_t magic;     // This should be set to "RSA1" (0x31415352) for public keys and to "RSA2" (0x32415352) for private keys.
    uint32_t bitlen;    // Number of bits in the modulus. In practice, this must always be a multiple of eight.
    uint32_t pubexp;    // The public exponent.
};

int validate_pvk_header(unsigned char *buf, size_t buf_len) 
{
    struct pvk_header *h = (struct pvk_header*)buf;
    if (h->magic != MS_PVKMAGIC) {
        ERROR_MSG("Target buffer doesn't contain a valid PVK header.");
        return -1;
    }
    if (h->encrypted == 0) {
        ERROR_MSG("Target is not encrypted.");
        return -1;
    }
    if (h->encrypted && h->salt_len == 0) {
        ERROR_MSG("File is encrypted but salt length is zero.");
        return -1;
    }
    // XXX: check for wrap
    if (h->salt_len + sizeof(struct pvk_header) > buf_len) {
        ERROR_MSG("Bad salt length value.");
        return -1;
    }
    // basic checks done - looks like a PVK header
    return 0;
}

int decrypt_pvk(uint8_t *buf, size_t buf_len, char *output_file, uint64_t key) 
{
    if (validate_pvk_header(buf, buf_len) != 0) {
        ERROR_MSG("Target doesn't appear to be a valid PVK file.");
        return -1;
    }
    // The encrypted PVK is structured like this:
    // HEADER | SALT | PRIVATE BLOB HEADER | ENCRYPTED KEY DATA
    struct pvk_header *header = (struct pvk_header*)buf;
    uint8_t *buf_ptr = buf;
    // we rebuild the header with a zero salt:
    // HEADER | PRIVATE BLOB HEADER | ENCRYPTED KEY DATA 
    // the key_len includes the size of blob header
    size_t out_len = sizeof(struct pvk_header) + header->key_len;
    uint8_t *out_buf = calloc(1, out_len);
    uint8_t *out_ptr = out_buf;
    // copy the original header which will be modified next
    memcpy(out_ptr, buf_ptr, sizeof(struct pvk_header));
    // reset the fields - because openssl will try to decrypt if salt_len != 0
    struct pvk_header *new_header = (struct pvk_header*)out_buf;
    new_header->encrypted = 0;
    new_header->salt_len = 0;
    out_ptr += sizeof(struct pvk_header);
    // everything after the blob header was encrypted and now will be decrypted - nothing changes in the blob header
    // we skip the salt since it's unused in the decrypted version
    buf_ptr += sizeof(struct pvk_header) + header->salt_len;
    memcpy(out_ptr, buf_ptr, sizeof(struct blob_header));
    out_ptr += sizeof(struct blob_header);
    buf_ptr += sizeof(struct blob_header);
    // setup the encryption key
    // last 11 bits are zero
    // hurray to US export backdoors 😉
    uint8_t key_buf[16] = {0};
    // setup the initial 40 bits
    *(uint64_t*)key_buf = key;
    
    OUTPUT_MSG("🔑  Encryption key: ");
    for (int i = 0; i < sizeof(key_buf); i++) {
        OUTPUT_MSG("%02x", key_buf[i]);
    }
    OUTPUT_MSG("\n");
    // the key_len size includes the blob header so remove it
    size_t decrypt_size = header->key_len - sizeof(struct blob_header);
    CCCryptorStatus status = kCCSuccess;
    size_t written = 0;
    status = CCCrypt(kCCDecrypt, 
                    kCCAlgorithmRC4,
                    0,                  // no options
                    key_buf,
                    sizeof(key_buf),    // only 128 bits are used!
                    NULL,               // no IV
                    buf_ptr,
                    decrypt_size,
                    out_ptr,
                    decrypt_size,
                    &written);
#if 0
    // OpenSSL version for reference
    // DEBUG_MSG("Using OpenSSL version...");
    int written = -1;
    EVP_CIPHER_CTX ctx;
    EVP_CIPHER_CTX_init(&ctx);
    EVP_DecryptInit_ex(&ctx, EVP_rc4(), NULL, key_buf, NULL);
    EVP_DecryptUpdate(&ctx, out_ptr, &written, buf_ptr, decrypt_size);
    EVP_DecryptFinal_ex(&ctx, out_ptr, &written);
#endif
    struct rsa_header *rsa_header = (struct rsa_header*)out_ptr;
    if (rsa_header->magic == 0x32415352 && (rsa_header->bitlen % 8) == 0) {
        OUTPUT_MSG("👍  Decrypted content appears to contain valid RSA private key.\n");
    }
    OUTPUT_MSG("✍️   Writing decrypted PVK file...\n");
    int fd = open(output_file, O_CREAT | O_RDWR, 0666);
    if (fd < 0) {
        ERROR_MSG("Failed to open output file.");
        return -1;
    }
    write(fd, out_buf, out_len);
    close(fd);
    OUTPUT_MSG("\n✅  All done! Now you can use OpenSSL to convert the keys. Tested with openssl-1.0.2g, newer versions removed PVK support.\n");
    return 0;
}

int read_file(char *path, unsigned char**buf, size_t *size) 
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        ERROR_MSG("Failed to open %s.", path);
        return 1;
    }
    struct stat fs = {0};
    if (fstat(fd, &fs) < 0) {
        ERROR_MSG("Failed to fstat %s.", path);
        close(fd);
        return 1;
    }
    *buf = calloc(1, fs.st_size);
    if (*buf == NULL) {
        ERROR_MSG("Malloc failure.");
        close(fd);
        return 1;
    }
    if (read(fd, *buf, fs.st_size) != fs.st_size) {
        ERROR_MSG("Failed to read %s.", path);
        free(*buf);
        *buf = NULL;
        close(fd);
        return 1;
    }
    *size = fs.st_size;
    close(fd);
    return 0;
}

void header(void)
{
    OUTPUT_MSG("--------------------------------------------\n");
    OUTPUT_MSG("             40-bit PVK Decryptor\n");
    OUTPUT_MSG("    (c) fG!, 2025, All rights reserved.\n");
    OUTPUT_MSG("  reverser@put.as - https://reverse.put.as\n");
    OUTPUT_MSG("--------------------------------------------\n");
    OUTPUT_MSG("\n");
}

void help(const char *name)
{
    header();
    printf(
           "Usage: %s -i <input filename> -o <output filename> -k key [-h]\n\n"
           "Command options:\n"
           "  -i, --input value       PVK file to crack\n"
           "  -o, --output value      Decrypted PVK file output\n"
           "  -k, --key value         The 40-bit decryption key\n"
           "\n", name);
}

int main(int argc, const char * argv[]) {
    // required structure for long options
    static struct option long_options[]={
        { "input", required_argument, NULL, 'i' },
        { "output", required_argument, NULL, 'o' },
        { "key", required_argument, NULL, 'k' },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };
    int option_index = 0;
    int c = 0;

    char *input_file = NULL;
    char *output_file = NULL;
    uint64_t key = 0;
    
    // process command line options
    while ((c = getopt_long (argc, (char * const*)argv, "hi:o:k:", long_options, &option_index)) != -1)
    {
        switch (c)
        {
            case 'i':
                input_file = optarg;
                break;
            case 'o':
                output_file = optarg;
                break;
            case 'k':
                key = strtoull(optarg, NULL, 0);
                break;
            case 'h':
                help(argv[0]);
                exit(0);
            default:
                break;
        }
    }

    if (!input_file) {
        ERROR_MSG("Missing input file argument.");
        help(argv[0]);
        return EXIT_FAILURE;
    }
    if (!output_file) {
        ERROR_MSG("Missing output file argument.");
        help(argv[0]);
        return EXIT_FAILURE;        
    }
    if (!key) {
        ERROR_MSG("Please set a decryption key.");
        help(argv[0]);
        return EXIT_FAILURE;
    }

    unsigned char *buf = NULL;
    size_t buf_len = 0;
    if (read_file(input_file, &buf, &buf_len)) {
        exit(1);
    }

    header();
    OUTPUT_MSG("⏳  Executing PVK decryption...\n");
    decrypt_pvk(buf, buf_len, output_file, key);

    return 0;
}
