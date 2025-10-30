# HyperShield Makefile
# Professional build system with pattern rules

# Compiler and flags
CC = gcc
CFLAGS = -Wall -Wextra -Werror -std=c11 -O2 -g
CFLAGS += -fstack-protector-strong -D_FORTIFY_SOURCE=2
CFLAGS += -Iinclude

# Linker flags and libraries
LDFLAGS = -lcurl -ljson-c

# Directories
SRC_DIR = src
INCLUDE_DIR = include
BUILD_DIR = build
BIN_DIR = bin

# Source files (automatically find all .c files in src/)
SOURCES = $(wildcard $(SRC_DIR)/*.c)

# Object files (convert src/file.c to build/file.o)
OBJECTS = $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(SOURCES))

# Output binary
TARGET = $(BIN_DIR)/hypershield

# Default target
.PHONY: all
all: directories $(TARGET)

# Create necessary directories
.PHONY: directories
directories:
	@mkdir -p $(BUILD_DIR)
	@mkdir -p $(BIN_DIR)

# Link all object files into final binary
$(TARGET): $(OBJECTS)
	@echo "Linking $(TARGET)..."
	$(CC) $(OBJECTS) -o $(TARGET) $(LDFLAGS)
	@echo "Build successful: $(TARGET)"
	@echo ""
	@echo "Binary: $(TARGET)"
	@ls -lh $(TARGET)

# Pattern rule: compile any .c file to .o file
# This single rule handles ALL source files
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c $(INCLUDE_DIR)/hypershield.h
	@echo "Compiling $<..."
	$(CC) $(CFLAGS) -c $< -o $@

# Clean build artifacts
.PHONY: clean
clean:
	@echo "Cleaning build artifacts..."
	rm -rf $(BUILD_DIR) $(BIN_DIR)
	@echo "Clean complete"

# Rebuild from scratch
.PHONY: rebuild
rebuild: clean all

# Install to local test directory (for testing before VIB)
.PHONY: install-local
install-local: all
	@echo "Installing to /tmp/hypershield-test..."
	mkdir -p /tmp/hypershield-test/opt/hypershield
	cp $(TARGET) /tmp/hypershield-test/opt/hypershield/
	chmod +x /tmp/hypershield-test/opt/hypershield/hypershield
	@echo "Installed to /tmp/hypershield-test"
	@echo "Test with: /tmp/hypershield-test/opt/hypershield/hypershield"

# Show build info
.PHONY: info
info:
	@echo "HyperShield Build Information"
	@echo "=============================="
	@echo "Compiler:       $(CC)"
	@echo "Compiler flags: $(CFLAGS)"
	@echo "Linker flags:   $(LDFLAGS)"
	@echo "Source files:   $(SOURCES)"
	@echo "Object files:   $(OBJECTS)"
	@echo "Target binary:  $(TARGET)"
	@echo ""
	@echo "Available targets:"
	@echo "  make all          - Build HyperShield binary"
	@echo "  make clean        - Remove build artifacts"
	@echo "  make rebuild      - Clean and rebuild from scratch"
	@echo "  make install-local- Install to /tmp for testing"
	@echo "  make check-deps   - Check required dependencies"
	@echo "  make info         - Show this information"

# Check if required libraries are installed
.PHONY: check-deps
check-deps:
	@echo "Checking dependencies..."
	@echo ""
	@pkg-config --exists json-c && echo "✓ json-c found" || echo "✗ json-c NOT FOUND (install json-c)"
	@pkg-config --exists libcurl && echo "✓ libcurl found" || echo "✗ libcurl NOT FOUND (install curl)"
	@which gcc > /dev/null && echo "✓ gcc found" || echo "✗ gcc NOT FOUND (install gcc)"
	@echo ""
	@echo "If dependencies are missing, install with:"
	@echo "  sudo pacman -S base-devel curl json-c"
