#ifndef SCANNER_H
#define SCANNER_H

#include <stdint.h>


void scan_port(const char *ip, uint16_t port);
void scan_ports(const char *ip, uint16_t start_port, uint16_t end_port);

#endif // SCANNER_H
