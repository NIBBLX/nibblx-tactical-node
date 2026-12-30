CXX      := g++
CXXFLAGS := -std=c++20 -O3 -Wall -Wextra -Werror -pthread -I../engine-io/include
LDFLAGS  := -pthread
ENGINE_A := ../engine-io/build/libfaultplane_io.a

.PHONY: all clean

all: build/faultplane-qemu

build/faultplane-qemu: src/faultplane_qemu.cpp $(ENGINE_A)
	@mkdir -p build
	$(CXX) $(CXXFLAGS) src/faultplane_qemu.cpp $(ENGINE_A) -o $@ $(LDFLAGS)

clean:
	rm -rf build
