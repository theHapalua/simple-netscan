#include "scanner.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>


struct pseudo_header {
    u_int32_t source_address;
    u_int32_t dest_address;
    u_int8_t placeholder;
    u_int8_t protocol;
    u_int16_t tcp_length;
};

// Compute standard IP/TCP checksum
unsigned short csum(unsigned short *ptr, int nbytes) {
    register long sum;
    unsigned short oddbyte;
    register short answer;

    sum = 0;
    while (nbytes > 1) {
        sum += *ptr++;
        nbytes -= 2;
    }
    if (nbytes == 1) {
        oddbyte = 0;
        *((u_char*)&oddbyte) = *(u_char*)ptr;
        sum += oddbyte;
    }

    sum = (sum >> 16) + (sum & 0xffff);
    sum = sum + (sum >> 16);
    answer = (short)~sum;
    return (answer);
}

// Discover local IP address routing to the given target IP
int get_local_ip(const char *target_ip, char *buffer) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return 0;
    
    struct sockaddr_in serv;
    memset(&serv, 0, sizeof(serv));
    serv.sin_family = AF_INET;
    serv.sin_addr.s_addr = inet_addr(target_ip);
    serv.sin_port = htons(53); // DNS port
    
    // Using connect on UDP helps find the routing interface interface dynamically
    if (connect(sock, (const struct sockaddr*) &serv, sizeof(serv)) < 0) {
        close(sock);
        return 0;
    }
    
    struct sockaddr_in name;
    socklen_t namelen = sizeof(name);
    if (getsockname(sock, (struct sockaddr*) &name, &namelen) < 0) {
         close(sock);
         return 0;
    }
    
    inet_ntop(AF_INET, &name.sin_addr, buffer, INET_ADDRSTRLEN);
    close(sock);
    return 1;
}

// Shared structure to pass arguments to the receiver thread
typedef struct {
    char target_ip[INET_ADDRSTRLEN];
    uint16_t start_port;
    uint16_t end_port;
    int socket_fd;
    volatile int *stop_flag;
    int8_t *results; // Array to hold port states
} receiver_args_t;

// Receiver thread to listen for all responses asynchronously
    // Receiver thread to listen for all responses asynchronously
void *receiver_thread(void *arg) {
    receiver_args_t *args = (receiver_args_t *)arg;
    char recv_buf[4096];
    struct sockaddr_in rsin;
    socklen_t rsin_len = sizeof(rsin);
    uint32_t target_ip_addr = inet_addr(args->target_ip);

    // Keep listening until the main thread tells us to stop
    while (!*(args->stop_flag)) {
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(args->socket_fd, &readfds);

        struct timeval tv;
        tv.tv_sec = 0; 
        tv.tv_usec = 100000;

        int retval = select(args->socket_fd + 1, &readfds, NULL, NULL, &tv);
        if (retval == -1) {
            perror("select()");
            break;
        } else if (retval == 0) {
            // Receive timeout reached, loop back to check stop_flag
            continue;
        }

        struct sockaddr_in rsin;
        socklen_t rsin_len = sizeof(rsin);
        int bytes_received = recvfrom(args->socket_fd, recv_buf, 4096, 0, (struct sockaddr*)&rsin, &rsin_len);
        if (bytes_received < 0) {
            continue; 
        }

        struct iphdr *riph = (struct iphdr *)recv_buf;
        
        // Ensure the packet is TCP and actually from our target IP
        if (riph->protocol == IPPROTO_TCP && riph->saddr == target_ip_addr) {
            struct tcphdr *rtcph = (struct tcphdr *)(recv_buf + (riph->ihl * 4));
            
            // Validate the packet was sent to our static source port (12345)
            // and the source port of the packet is within our scan range.
            uint16_t returning_port = ntohs(rtcph->source);
            if (ntohs(rtcph->dest) == 12345 && 
                returning_port >= args->start_port && 
                returning_port <= args->end_port) {
                
                // Determine port states based on flags and save to array
                uint32_t array_index = returning_port - args->start_port;
                if (rtcph->syn && rtcph->ack) {
                    args->results[array_index] = 1; // 1 = Open
                } else if (rtcph->rst) {
                    args->results[array_index] = -1; // -1 = Closed
                }
            }
        }
    }
    
    return NULL;
}

// Sends a single raw SYN packet without blocking
void send_syn_packet(int s, const char *local_ip, const char *target_ip, uint16_t target_port) {
    char datagram[4096];
    struct iphdr *iph = (struct iphdr *) datagram;
    struct tcphdr *tcph = (struct tcphdr *) (datagram + sizeof(struct ip));
    struct sockaddr_in sin;
    struct pseudo_header psh;

    sin.sin_family = AF_INET;
    sin.sin_port = htons(target_port);
    sin.sin_addr.s_addr = inet_addr(target_ip);

    memset(datagram, 0, 4096);

    iph->ihl = 5;
    iph->version = 4;
    iph->tos = 0;
    iph->tot_len = sizeof(struct ip) + sizeof(struct tcphdr);
    iph->id = htons(54321); 
    iph->frag_off = 0;
    iph->ttl = 255;
    iph->protocol = IPPROTO_TCP;
    iph->check = 0;
    iph->saddr = inet_addr(local_ip);
    iph->daddr = sin.sin_addr.s_addr;
    iph->check = csum((unsigned short *) datagram, iph->tot_len);

    tcph->source = htons(12345); // Fixed source port
    tcph->dest = htons(target_port);
    tcph->seq = htonl(1105024978);
    tcph->ack_seq = 0;
    tcph->doff = 5; 
    tcph->fin = 0;
    tcph->syn = 1; 
    tcph->rst = 0;
    tcph->psh = 0;
    tcph->ack = 0;
    tcph->urg = 0;
    tcph->window = htons(5840); 
    tcph->check = 0; 
    tcph->urg_ptr = 0;

    psh.source_address = inet_addr(local_ip);
    psh.dest_address = sin.sin_addr.s_addr;
    psh.placeholder = 0;
    psh.protocol = IPPROTO_TCP;
    psh.tcp_length = htons(sizeof(struct tcphdr));

    int psize = sizeof(struct pseudo_header) + sizeof(struct tcphdr);
    char *pseudogram = malloc(psize);
    memcpy(pseudogram, (char *)&psh, sizeof(struct pseudo_header));
    memcpy(pseudogram + sizeof(struct pseudo_header), tcph, sizeof(struct tcphdr));

    tcph->check = csum((unsigned short *) pseudogram, psize);
    free(pseudogram);

    if (sendto(s, datagram, iph->tot_len, 0, (struct sockaddr *) &sin, sizeof(sin)) < 0) {
        perror("sendto failed");
    }
}

void scan_ports(const char *ip, uint16_t start_port, uint16_t end_port) {
    char local_ip[INET_ADDRSTRLEN];
    if (!get_local_ip(ip, local_ip)) {
        strcpy(local_ip, "127.0.0.1");
    }

    // Create a raw socket for BOTH sending and receiving
    int s = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (s < 0) {
        if (errno == EPERM) {
            fprintf(stderr, "Error: Root privileges are required to create raw sockets (run via sudo).\n");
        } else {
            perror("Socket creation failed");
        }
        return;
    }

    int one = 1;
    const int *val = &one;
    if (setsockopt(s, IPPROTO_IP, IP_HDRINCL, val, sizeof(one)) < 0) {
        perror("Error setting IP_HDRINCL");
        close(s);
        return;
    }

    volatile int stop_flag = 0;
    
    // Allocate array dynamically based on number of ports scanned. 0 = Filtered/Unknown
    uint32_t num_ports = (end_port - start_port) + 1;
    int8_t *results = calloc(num_ports, sizeof(int8_t));
    if (!results) {
        perror("Failed to allocate memory for results array");
        close(s);
        return;
    }

    // Setup and launch receiver thread
    pthread_t recv_thread;
    receiver_args_t recv_args;
    strcpy(recv_args.target_ip, ip);
    recv_args.start_port = start_port;
    recv_args.end_port = end_port;
    recv_args.socket_fd = s;
    recv_args.stop_flag = &stop_flag;
    recv_args.results = results;

    if (pthread_create(&recv_thread, NULL, receiver_thread, &recv_args) != 0) {
        perror("Failed to create receiver thread");
        free(results);
        close(s);
        return;
    }

    // Sender loop 
    for (uint16_t port = start_port; port <= end_port; port++) {
        send_syn_packet(s, local_ip, ip, port);
        
        // Sleep 1 microsecond between sends 
        usleep(100); 
    }

    // Wait 2 seconds for any final straggling packets to return, then tell receiver to stop
    sleep(2);
    stop_flag = 1;

    // Clean up receiver thread
    pthread_join(recv_thread, NULL);
    close(s);

    // Print all results sequentially
    for (uint16_t port = start_port; port <= end_port; port++) {
        uint32_t array_index = port - start_port;
        if (results[array_index] == 1) {
            printf("Port %d is open\n", port);
        } else if (results[array_index] == -1) {
            printf("Port %d is closed\n", port);
        } else {
            // Uncomment if you want filtered ports to print too
            // printf("Port %d is filtered\n", port);
        }
    }

    free(results);
}
