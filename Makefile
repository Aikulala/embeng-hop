CC ?= cc
CFLAGS ?= -O2
BASE = -std=c11 -Wall -Wextra -Werror -fno-omit-frame-pointer \
       -Isrc -Ithird_party/monocypher -Ithird_party/ikcp
# vendored code: same flags minus warnings upstream doesn't clean up
VENDOR_CFLAGS = -std=c11 -Wall -Wextra -Wno-unused-parameter \
                -fno-omit-frame-pointer \
                -Isrc -Ithird_party/monocypher -Ithird_party/ikcp

OBJ = build/hop_wire.o build/hop_config.o build/hop_engine.o \
      build/monocypher.o build/ikcp.o
HDR = src/hop.h src/hop_config.h

all: embeng-hop-server embeng-hop-client

build:
	mkdir -p build

build/%.o: src/%.c $(HDR) | build
	$(CC) $(BASE) $(CFLAGS) -c -o $@ $<

build/monocypher.o: third_party/monocypher/monocypher.c | build
	$(CC) $(VENDOR_CFLAGS) $(CFLAGS) -c -o $@ $<

build/ikcp.o: third_party/ikcp/ikcp.c | build
	$(CC) $(VENDOR_CFLAGS) $(CFLAGS) -c -o $@ $<

build/main_server.o: src/main.c $(HDR) | build
	$(CC) $(BASE) $(CFLAGS) -DHOP_DEFAULT_SERVER=1 -c -o $@ $<

build/main_client.o: src/main.c $(HDR) | build
	$(CC) $(BASE) $(CFLAGS) -DHOP_DEFAULT_SERVER=0 -c -o $@ $<

embeng-hop-server: build/main_server.o $(OBJ)
	$(CC) $(CFLAGS) -pthread -o $@ $^

embeng-hop-client: build/main_client.o $(OBJ)
	$(CC) $(CFLAGS) -pthread -o $@ $^

# --- tests ---
tests/test_wire: tests/test_wire.c build/hop_wire.o build/monocypher.o
	$(CC) $(BASE) $(CFLAGS) -o $@ tests/test_wire.c \
	    build/hop_wire.o build/monocypher.o

tests/udp_shim.so: tests/udp_shim.c
	$(CC) -std=c11 -Wall -Wextra -fPIC -shared -o $@ $< -ldl

test: all tests/test_wire tests/udp_shim.so
	./tests/test_wire
	python3 tests/integration.py ./embeng-hop-server ./embeng-hop-client

SAN = -fsanitize=address,undefined -fno-sanitize-recover=all -g
sanitize:
	$(MAKE) clean
	$(MAKE) all tests/test_wire tests/udp_shim.so CFLAGS="-O1 -g $(SAN)"
	./tests/test_wire
	python3 tests/integration.py ./embeng-hop-server ./embeng-hop-client

# --- Android arm64 client (Termux / jniLibs executable) ---
# butuh ANDROID_NDK_HOME; contoh:
#   make android-client ANDROID_NDK_HOME=$HOME/Android/Sdk/ndk/26.1.10909125
android-client:
	@test -n "$(ANDROID_NDK_HOME)" || { echo "set ANDROID_NDK_HOME dulu"; exit 1; }
	$(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang \
	    $(BASE) -Wno-unused-parameter -O2 -fPIE -pie -DHOP_DEFAULT_SERVER=0 \
	    -pthread -o embeng-hop-client-android-arm64 src/main.c src/hop_wire.c \
	    src/hop_config.c src/hop_engine.c \
	    third_party/monocypher/monocypher.c third_party/ikcp/ikcp.c

clean:
	rm -rf build embeng-hop-server embeng-hop-client tests/test_wire \
	       embeng-hop-client-android-arm64 tests/udp_shim.so

.PHONY: all test sanitize android-client clean
