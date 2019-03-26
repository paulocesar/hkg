all: macflooder.o dns.o header.o dnshijacker.o dnshijacker macflooder arpflooder arpspoofing
flood: macflooder.o macflooder
arpflooder: arpflooder.o arpflooder
dns: dnso header.o dnshijacker.o dnshijacker
arpspoofer: arpspoofing

CXX = gcc -g -Wall
FLAGS = -lnet -lpcap

macflooder: macflooder.o
	$(CXX) -o $@ $< $(FLAGS)

arpflooder: arpflooder.o
	$(CXX) -o $@ $< $(FLAGS)

dnshijacker: dns.o header.o dnshijacker.o
	$(CXX) -o dnshijacker $^ $(FLAGS)

arpspoofing: arpspoofing.o
	$(CXX) -o $@ $< $(FLAGS)

%.o: %.c
	$(CXX) -c $< -o $@

clean:
	rm *.o
	rm dnshijacker
	rm macflooder
	rm arpflooder
	rm arpspoofing
