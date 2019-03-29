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
    // A 16 bit identifier assigned by the program that
    // generates any kind of query. this identifier is copied
    // the corresponding reply and can be used by the requester
    // to match up replies to outstanding queries
    uint16_t id;

    // Synthesized flags without using bit fields
    uint16_t flags;

    // an unsigned 16 bit integer specifying the number of
    // entries in the question section
    uint16_t qd_count;

    // an unsigned 16 bit integer specifying the number of
    // resource records in the answer question
    uint16_t an_count;

    // an unsigned 16 bit integer specifying the number of name
    // server resource records in the authority recors section
    uint16_t ns_count;

    // an unsigned 16 bit integer specifying the number of
    // resource records in the additional records section
    uint16_t ar_count;
};

typedef struct dns_header dns_header;

/**
 * transforms the DNS string format to human readable format
 *  for example, take '\03'www'\04'abc'\03'com'\00' and generate www.abc.com
 *
 * \param *buff the buffer in which to write
 * \param *name the domain name
 */
void get_domain_name(char *buff, char *name);

#endif;
