#include "cli.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <getopt.h>

void print_usage(const char *prog_name) {
    printf("Usage: %s -t <IP_ADDRESS> -p <PORTS>\n\n", prog_name);
    printf("Options:\n");
    printf("  -t <IP>      Target IPv4 address to scan (e.g. 192.168.1.1)\n");
    printf("  -p <PORTS>   Port(s) to scan. Can be a single port (80) or a range (1-1024)\n");
    printf("  -h           Print this help menu\n\n");
    printf("Examples:\n");
    printf("  sudo %s -t 127.0.0.1 -p 80\n", prog_name);
    printf("  sudo %s -t 192.168.0.5 -p 20-100\n", prog_name);
}

int parse_args(int argc, char *argv[], CliOptions *options) {
    int opt;
    char *port_str = NULL;

    // Initialize defaults
    memset(options->target_ip, 0, sizeof(options->target_ip));
    options->start_port = 0;
    options->end_port = 0;
    options->help_requested = false;

    // Parse arguments using getopt
    while ((opt = getopt(argc, argv, "ht:p:")) != -1) {
        switch(opt) {
            case 'h':
                options->help_requested = true;
                return 0; // Return 0 to gracefully exit main after printing help
            case 't':
                strncpy(options->target_ip, optarg, sizeof(options->target_ip) - 1);
                options->target_ip[sizeof(options->target_ip) - 1] = '\0';
                break;
            case 'p':
                port_str = optarg;
                break;
            default:
                return 0; // Invalid argument parsed
        }
    }

    // Validate we got an IP
    if (strlen(options->target_ip) == 0) {
        fprintf(stderr, "Error: Target IP address (-t) is required.\n");
        return 0;
    }

    // Validate the IP format
    if (!is_valid_ip(options->target_ip)) {
        fprintf(stderr, "Error: Invalid IP address format '%s'.\n", options->target_ip);
        return 0;
    }

    // Parse the port argument
    if (port_str == NULL) {
        fprintf(stderr, "Error: Port(s) (-p) are required.\n");
        return 0;
    }

    char *dash = strchr(port_str, '-');
    if (dash) {
        // Range of ports 
        *dash = '\0'; // Split the string by null terminating the dash
        options->start_port = (uint16_t)atoi(port_str);
        options->end_port = (uint16_t)atoi(dash + 1);
        *dash = '-'; // Restore string just in case
        
        if (options->start_port > options->end_port || options->start_port == 0) {
            fprintf(stderr, "Error: Invalid port range.\n");
            return 0;
        }
    } else {
        // Single port 
        uint16_t port = (uint16_t)atoi(port_str);
        if (port == 0) {
            fprintf(stderr, "Error: Invalid port.\n");
            return 0;
        }
        options->start_port = port;
        options->end_port = port;
    }

    return 1;
}
