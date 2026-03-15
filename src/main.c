#include <stdio.h>
#include <stdlib.h>
#include "scanner.h"
#include "cli.h"

int main(int argc, char *argv[]) {
    CliOptions options;

    if (!parse_args(argc, argv, &options)) {
        if (options.help_requested) {
            print_usage(argv[0]);
        }
        return 1;
    }

    if (options.start_port == options.end_port) {
        printf("Starting SYN scan on %s (Port %u)...\n", options.target_ip, options.start_port);
    } else {
        printf("Starting SYN scan on %s (Ports %u to %u)...\n", options.target_ip, options.start_port, options.end_port);
    }

    scan_ports(options.target_ip, options.start_port, options.end_port);
    printf("Scan complete.\n");

    return 0;
}
