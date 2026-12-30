CXX := g++
CXXFLAGS := -std=c++20 -O3 -Wall -Wextra -Werror -Iinclude

.PHONY: all lib test test-asan clean

all: lib

lib: build/libtactical_pir.a

build/tactical_pir.o: src/tactical_pir.cpp include/tactical_pir.h
	@mkdir -p build
	$(CXX) $(CXXFLAGS) -c src/tactical_pir.cpp -o $@

build/libtactical_pir.a: build/tactical_pir.o
	ar rcs $@ $<

test: lib
	$(CXX) $(CXXFLAGS) tests/test_pir.cpp build/libtactical_pir.a -o build/test_pir
	./build/test_pir

test-asan:
	@mkdir -p build
	$(CXX) -std=c++20 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror -Iinclude \
		src/tactical_pir.cpp tests/test_pir.cpp -o build/test_pir_asan
	./build/test_pir_asan

clean:
	rm -rf build
