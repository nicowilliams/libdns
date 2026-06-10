#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>

#include <err.h>

#include "dns.h"

/*
 * Regression: dns_d_expand() could loop forever on a crafted DNS message.
 *
 * The compression-pointer loop is guarded by DNS_D_MAXPTRS, but that counter
 * was reset after every label was consumed, so a name that alternates
 * label / pointer / label / pointer ... never reached the limit and the
 * expander spun forever, burning CPU.  Because dns_d_expand() runs on
 * untrusted responses, any server (or off-path spoofer) could wedge a
 * resolver with a few bytes -- a remote denial of service.
 *
 * A SIGALRM watchdog turns a regression (infinite loop) into a test
 * failure instead of a hang.
 */

static void on_alarm(int signo) {
	(void)signo;
	/* Use _exit: returning from the handler would resume the loop. */
	static const char msg[] = "FAIL: dns_d_expand() did not terminate (infinite loop)\n";
	if (write(2, msg, sizeof msg - 1)) { /* nothing */ }
	_exit(1);
}

/* Build a packet of `n` raw bytes after the 12-byte header. */
static struct dns_packet *mkpacket(const unsigned char *rdata, size_t n) {
	struct dns_packet *P = dns_p_make(12 + n, NULL);
	if (!P)
		err(1, "dns_p_make");
	memset(P->data, 0, 12);
	memcpy(&P->data[12], rdata, n);
	P->end = 12 + n;
	return P;
}

int main(void) {
	char name[DNS_D_MAXNAME + 1];
	int error;
	size_t n;

	signal(SIGALRM, on_alarm);
	alarm(5);

	/* Case 1: label "a" at offset 12, then a pointer back to offset 12. */
	{
		unsigned char rd[] = { 0x01, 'a', 0xC0, 0x0C };
		struct dns_packet *P = mkpacket(rd, sizeof rd);
		error = 0;
		n = dns_d_expand(name, sizeof name, 12, P, &error);
		if (n != 0 || error == 0)
			errx(1, "expected failure on self-referential name, got n=%zu error=%d", n, error);
		free(P);
	}

	/* Case 2: pointer that points to itself (offset 12 -> 12). */
	{
		unsigned char rd[] = { 0xC0, 0x0C };
		struct dns_packet *P = mkpacket(rd, sizeof rd);
		error = 0;
		n = dns_d_expand(name, sizeof name, 12, P, &error);
		if (n != 0 || error == 0)
			errx(1, "expected failure on self-pointer, got n=%zu error=%d", n, error);
		free(P);
	}

	/* Case 3: forward pointer (12 -> 14 -> back to 12) two-step cycle. */
	{
		unsigned char rd[] = { 0xC0, 0x0E, 0x01, 'a', 0xC0, 0x0C };
		struct dns_packet *P = mkpacket(rd, sizeof rd);
		error = 0;
		n = dns_d_expand(name, sizeof name, 12, P, &error);
		if (n != 0 || error == 0)
			errx(1, "expected failure on forward pointer cycle, got n=%zu error=%d", n, error);
		free(P);
	}

	/* Sanity: a legitimate backward-compressed name must still expand. */
	{
		/* offset 12: "example"(7) "com"(3) 0  (root at offset 24)
		 * offset 25: "www"(3) then pointer -> 12 */
		unsigned char rd[] = {
			7, 'e','x','a','m','p','l','e',
			3, 'c','o','m',
			0,
			3, 'w','w','w',
			0xC0, 0x0C
		};
		struct dns_packet *P = mkpacket(rd, sizeof rd);
		error = 0;
		n = dns_d_expand(name, sizeof name, 25, P, &error);
		if (error != 0 || 0 != strcmp(name, "www.example.com."))
			errx(1, "expected 'www.example.com.', got '%s' (n=%zu error=%d)", name, n, error);
		free(P);
	}

	warnx("OK");
	return 0;
}
