CXX ?= g++
AR ?= ar
CXXFLAGS_BASE := -std=c++20 -Wall -Wextra -Werror -Iinclude
CXXFLAGS_REL := $(CXXFLAGS_BASE) -O3 -DNDEBUG
CXXFLAGS_ASAN := $(CXXFLAGS_BASE) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer

BUILD_DIR := build
LIB := $(BUILD_DIR)/libtactical_ai.a
TEST_BIN := $(BUILD_DIR)/test_ai
TEST_ASAN_BIN := $(BUILD_DIR)/test_ai_asan

.PHONY: all clean test test-asan

all: $(LIB)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/tactical_ai.o: src/tactical_ai.cpp include/tactical_ai.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS_REL) -c $< -o $@

$(LIB): $(BUILD_DIR)/tactical_ai.o
	$(AR) rcs $@ $^

$(TEST_BIN): tests/test_ai.cpp $(LIB)
	$(CXX) $(CXXFLAGS_REL) $< $(LIB) -o $@

$(TEST_ASAN_BIN): tests/test_ai.cpp src/tactical_ai.cpp include/tactical_ai.h | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS_ASAN) tests/test_ai.cpp src/tactical_ai.cpp -o $@

test: $(TEST_BIN)
	./$(TEST_BIN)

test-asan: $(TEST_ASAN_BIN)
	./$(TEST_ASAN_BIN)

clean:
	rm -rf $(BUILD_DIR)
