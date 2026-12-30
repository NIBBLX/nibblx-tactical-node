CXX := g++
CXXFLAGS := -std=c++20 -O3 -Wall -Wextra -Werror -Iinclude

.PHONY: all lib test test-asan clean

all: lib

lib: build/libtactical_crypto.a

build/tactical_crypto.o: src/tactical_crypto.cpp include/tactical_crypto.h
	@mkdir -p build
	$(CXX) $(CXXFLAGS) -c src/tactical_crypto.cpp -o $@

build/libtactical_crypto.a: build/tactical_crypto.o
	ar rcs $@ $<

test: lib
	$(CXX) $(CXXFLAGS) tests/test_crypto.cpp build/libtactical_crypto.a -o build/test_crypto
	./build/test_crypto

test-asan:
	@mkdir -p build
	$(CXX) -std=c++20 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror -Iinclude \
		src/tactical_crypto.cpp tests/test_crypto.cpp -o build/test_crypto_asan
	./build/test_crypto_asan

clean:
	rm -rf build
