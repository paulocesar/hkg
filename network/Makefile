all: macflooder.o dns.o header.o dnshijacker.o dnshijacker macflooder arpflooder arpspoofing
flood: macflooder.o macflooder
arpflooder: arpflooder.o
dns: dnso header.o dnshijacker.o dnshijacker
arpspoofing: arpspoofing.o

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
	rm arpflooder
	rm arpspoofing
	rm dnshijacker
	rm macflooder
