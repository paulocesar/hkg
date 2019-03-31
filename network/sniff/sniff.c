#include <stdio.h>
#include <stdlib.h>
#include <errno.h>

#include <arpa/inet.h>
#include <net/ethernet.h>
// #include <netinet/ether.h>
#include <netinet/if_ether.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <netdb.h>

#include <pcap.h>

#ifndef ETHER_HDRLEN
#define ETHER_HDRLEN 14
#endif

struct sniff_ip {
    // header length, version
    u_int8_t ip_vhl;
#define IP_V(ip)	(((ip)->ip_vhl & 0xf0) >> 4)
#define IP_HL(ip)	((ip)->ip_vhl & 0x0f)
    // type of service
    u_int8_t ip_tos;
    // total length
    u_int16_t ip_len;
    // identification
    u_int16_t ip_id;
    // fragment offset field
    u_int16_t ip_off;
// dont fragment flag
#define	IP_DF 0x4000
// more fragments flag
#define	IP_MF 0x2000
// mask for fragmenting bits
#define	IP_OFFMASK 0x1fff
    // time to live
    u_int8_t ip_ttl;
    // protocol
    u_int8_t ip_p;
    // checksum
    u_int16_t ip_sum;
    // source address
    struct in_addr ip_src;
    // desc address
    struct in_addr ip_dst;
};

u_int16_t handle_ethernet
(u_char *args, const struct pcap_pkthdr* pkthdr, const u_char *packet) {
    u_int caplen = pkthdr->caplen;
    u_int length = pkthdr->len;

    if (caplen < ETHER_HDRLEN) {
        fprintf(stdout, "Packet length less than ethernet header length\n");
        return -1;
    }

    struct ether_header *eptr;
    eptr = (struct ether_header *) packet;
    u_short ether_type = ntohs(eptr->ether_type);

    fprintf(
        stdout,
        "ethernet header - source: %s",
        ether_ntoa((const struct ether_addr *) &eptr->ether_shost)
    );

    fprintf(
        stdout,
        " destination: %s ",
        ether_ntoa((const struct ether_addr *) &eptr->ether_dhost)
    );

    if (ether_type == ETHERTYPE_IP) {
        fprintf(stdout, "(IP)");
    } else if (ether_type == ETHERTYPE_ARP) {
        fprintf(stdout, "(ARP)");
    } else if (ether_type == ETHERTYPE_REVARP) {
        fprintf(stdout, "(RARP)");
    } else {
        fprintf(stdout, "(?)");
    }

    fprintf(stdout, " %d\n", length);

    return ether_type;
}

u_char* handle_ip
(u_char *args, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    u_int length = pkthdr->len;
    length -= sizeof(struct ether_header);

    if (length < sizeof(struct sniff_ip)) {
        printf("truncated ip %d", length);
        return NULL;
    }

    const struct sniff_ip* ip;
    // jump pass the ethernet header
    ip = (struct sniff_ip *) (packet + sizeof(struct ether_header));

    // ip length
    int len = ntohs(ip->ip_len);
    // header length
    u_int hlen = IP_HL(ip);
    // ip version
    u_int version = IP_V(ip);

    if (version != 4) {
        fprintf(stdout, "Unknown version %d\n", version);
        return NULL;
    }

    if (hlen < 5) {
        fprintf(stdout, "bad-hlen %d\n", hlen);
    }

    if (length < len) {
        fprintf(stdout, "\ntruncated IP - %d bytes missing\n", len - length);
    }

    // check to see if we have the first fragment
    u_int off = ntohs(ip->ip_off);

    // aka no 1's in first 13 bits
    if ((off & 0x1fff) == 0) {

        // print SOURCE DESTINATION hlen version len offset
        fprintf(
            stdout,
            "IP: %s DEST: %s HLEN: %d VER: %d LEN: %d OFFSET: %d\n",
            inet_ntoa(ip->ip_src),
            inet_ntoa(ip->ip_dst),
            hlen,
            version,
            len,
            off
        );
    }

    struct hostent *hp = gethostbyaddr((char *) &(ip->ip_src), 4, AF_INET);

    if (hp) {
        fprintf(stdout, "%s\n", hp->h_name);

        char **alias;
        for (alias = hp->h_aliases; *alias != 0; alias++) {
            fprintf(stdout, "%s\n", *alias);
        }
    }

    return NULL;
}

void sniff_callback
(u_char *args, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    u_int16_t type = handle_ethernet(args, pkthdr, packet);

    if (type == ETHERTYPE_IP) {
        handle_ip(args, pkthdr, packet);
    } else if (type == ETHERTYPE_ARP) {

    } else if (type == ETHERTYPE_REVARP) {
    }

    fprintf(stdout, "\n");
}

int main (int argc, char **argv) {
    char *dev = NULL;
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* descr = NULL;

    // hold compiled program;
    struct bpf_program fp;
    // subnet mask
    bpf_u_int32 maskp;
    // ip
    bpf_u_int32 netp;

    u_char* args = NULL;

    // grab a device to peak into
    dev = pcap_lookupdev(errbuf);

    if (dev == NULL) {
        printf("%s\n", errbuf);
        exit(2);
    }

    // ask pcap for the network address and mask of the device
    pcap_lookupnet(dev, &netp, &maskp, errbuf);

    // open device for reading.
    // NOTE: defaulting to promiscuous mode
    descr = pcap_open_live(dev, BUFSIZ, 1, 2000, errbuf);

    if (descr == NULL) {
        printf("pcap_open_live(): %s\n", errbuf);
        exit(3);
    }

    if (argc > 1) {
        if (pcap_compile(descr, &fp, argv[1], 0, netp) == -1) {
            fprintf(stderr, "Error calling pcap_compile\n");
            exit(4);
        }

        if (pcap_setfilter(descr, &fp) == -1) {
            fprintf(stderr, "Error setting filter\n");
            exit(5);
        }
    }

    pcap_loop(descr, 0, sniff_callback, args);

    fprintf(stdout, "\nfinished\n");
    return 0;
}
