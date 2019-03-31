all: sniff

CXX = gcc -g -Wall
FLAGS = -lpcap

sniff: sniff.o
	$(CXX) -o $@ $< $(FLAGS)

%.o: %.c
	$(CXX) -c $< -o $@

clean:
	rm *.o
	rm sniff
