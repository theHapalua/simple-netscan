#ifndef CLI_H
#define CLI_H

#include <stdint.h>
#include <stdbool.h>

// Structure to hold parsed command line arguments
typedef struct {
    char target_ip[16]; // IPv4 max length is 15 + null terminator
    uint16_t start_port;
    uint16_t end_port;
    bool help_requested;
} CliOptions;

int parse_args(int argc, char *argv[], CliOptions *options);
void print_usage(const char *prog_name);

#endif // CLI_H
