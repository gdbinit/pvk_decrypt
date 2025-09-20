.PHONY: all pvk_decrypt

all: pvk_decrypt

pvk_decrypt:
	$(CC) -o pvk_decrypt main.c -O2

pvk_decrypt_openssl:
	$(CC) -o pvk_decrypt main.c -I/path_to/openssl-1.0.2g/include /path_to/openssl-1.0.2g/libcrypto.a -O2

linux:
	$(CC) -o pvk_decrypt main.c -I/path_to/openssl-1.0.2g/include /path_to/openssl-1.0.2g/libcrypto.a -O2

clean:
	rm -f pvk_decrypt *.o
