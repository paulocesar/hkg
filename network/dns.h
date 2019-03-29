#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <arpa/inet.h>

#ifndef __DNS_H_
#define __DNS_H_

typedef signed char int8_t;
typedef unsigned char uint8_t;
typedef short int16_t;
typedef unsigned short uint16_t;
typedef int int32_t;
typedef unsigned int uint32_t;

#define BUF_SIZE 65536
#define HOST_NAME_SIZE 100

// query type values
#define TYPE_A 1 // v4

// query type class values
#define CLASS_IN 1 // the internet

// DNS header
//                                1  1  1  1  1  1
//  0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                       ID                      |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |QR|  Opcode   |AA|TC|RD|RA| Z|AD|CD|   RCODE   |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                QDCOUNT/ZOCOUNT                |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                ANCOUNT/PRCOUNT                |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                NSCOUNT/UPCOUNT                |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
// |                    ARPCOUNT                   |
// +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+

struct dns_header {
    uint16_t id;
    uint16_t flags;
    uint16_t an_count;
    uint16_t ns_count;
    uint16_t ar_count;
};

typedef struct dns_header dns_header;

void get_domain_name(char *buff, char *name);

#endif;
