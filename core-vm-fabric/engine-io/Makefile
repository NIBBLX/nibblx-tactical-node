CXX ?= g++
AR  ?= ar
CXXFLAGS_BASE := -std=c++20 -Wall -Wextra -Werror -pthread -Iinclude
CXXFLAGS_REL  := $(CXXFLAGS_BASE) -O3 -march=native
CXXFLAGS_ASAN := $(CXXFLAGS_BASE) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
CXXFLAGS_TSAN := $(CXXFLAGS_BASE) -O1 -g -fsanitize=thread -fno-omit-frame-pointer

SRCS := src/page_codec.cpp src/nibblx_v3_core.cpp src/ring_drainer.cpp src/io_uring_backend.cpp src/tier_store.cpp src/uffd_bridge.cpp src/ffi_bridge.cpp
OBJS := build/page_codec.o build/nibblx_v3_core.o build/ring_drainer.o build/io_uring_backend.o build/tier_store.o build/uffd_bridge.o build/ffi_bridge.o

.PHONY: all lib test test-asan test-tsan clean

all: lib

build:
	mkdir -p build

build/%.o: src/%.cpp include/faultplane_engine.h include/engine_internal.hpp | build
	$(CXX) $(CXXFLAGS_REL) -c $< -o $@

lib: build/libfaultplane_io.a

build/libfaultplane_io.a: $(OBJS)
	$(AR) rcs $@ $^
	@echo "[engine-io] Built static library $@ (NIBBLX FaultPlane v3.0.0)"

test: build/libfaultplane_io.a
	$(CXX) $(CXXFLAGS_REL) tests/test_engine_io.cpp build/libfaultplane_io.a -o build/test_engine_io
	./build/test_engine_io

test-asan: | build
	$(CXX) $(CXXFLAGS_ASAN) $(SRCS) tests/test_engine_io.cpp -o build/test_engine_io_asan
	./build/test_engine_io_asan

test-tsan: | build
	$(CXX) $(CXXFLAGS_TSAN) $(SRCS) tests/test_engine_io.cpp -o build/test_engine_io_tsan
	setarch $$(uname -m) -R ./build/test_engine_io_tsan

clean:
	rm -rf build
