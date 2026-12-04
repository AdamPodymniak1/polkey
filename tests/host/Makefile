CXX      ?= g++
SAN      = -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer
CXXFLAGS = -std=c++17 -g -O1 -Wall -Wextra -Wno-unused-parameter -Wno-attributes -Ishim -I../../include $(SAN)
JSON     = ../../.pio/libdeps/esp32s3/ArduinoJson/src
ASAN_ENV = ASAN_OPTIONS=detect_leaks=0 setarch $(shell uname -m) -R

fuzz: fuzz_cbor
	$(ASAN_ENV) ./fuzz_cbor 2000000 1
	$(ASAN_ENV) ./fuzz_cbor 2000000 2

fuzz_cbor: fuzz_cbor.cpp ../../src/CborEngine.cpp
	$(CXX) $(CXXFLAGS) $^ -o $@

fuzz-libfuzzer: fuzz_cbor.cpp ../../src/CborEngine.cpp
	clang++ -std=c++17 -g -O1 -DLIBFUZZER -fsanitize=fuzzer,address,undefined -Ishim -I../../include $^ -o fuzz_cbor_lf
	@echo "run: ./fuzz_cbor_lf corpus/ -max_len=1024"

test_cbor_strict: test_cbor_strict.cpp ../../src/CborEngine.cpp
	$(CXX) $(CXXFLAGS) $^ -o $@

strict: test_cbor_strict
	$(ASAN_ENV) ./test_cbor_strict

test_ctap_validate: test_ctap_validate.cpp ../../src/CtapValidate.cpp ../../src/CborEngine.cpp
	$(CXX) $(CXXFLAGS) $^ -o $@

validate: test_ctap_validate
	$(ASAN_ENV) ./test_ctap_validate

test_security_logic: test_security_logic.cpp ../../src/TouchArbiter.cpp ../../src/PinTokens.cpp ../../src/PasswordGenerator.cpp ../../include/TouchArbiter.h ../../include/PinTokens.h ../../include/PinThrottle.h ../../include/PasswordGenerator.h
	$(CXX) -std=c++17 -g -O1 -Wall -Wextra -I../../include $(SAN) $(filter %.cpp,$^) -o $@ -lcrypto

test_ble: test_ble.cpp ../../src/CtapBle.cpp ../../src/TransportArbiter.cpp ../../src/CborEngine.cpp ../../src/CtapTunnel.cpp ../../include/CtapBle.h ../../include/TransportArbiter.h ../../include/CtapTunnel.h
	$(CXX) $(CXXFLAGS) $(filter %.cpp,$^) -o $@

ble: test_ble
	$(ASAN_ENV) ./test_ble

test_nfc: test_nfc.cpp ../../src/CtapNfc.cpp ../../src/NfcLink.cpp ../../include/NfcLink.h ../../src/TransportArbiter.cpp ../../src/CborEngine.cpp ../../include/CtapNfc.h ../../include/TransportArbiter.h
	$(CXX) $(CXXFLAGS) $(filter %.cpp,$^) -o $@

nfc: test_nfc
	$(ASAN_ENV) ./test_nfc

test_pbkdf2: test_pbkdf2.cpp ../../src/Pbkdf2.cpp ../../include/Pbkdf2.h
	$(CXX) $(CXXFLAGS) $(filter %.cpp,$^) -o $@ -lcrypto

pbkdf2: test_pbkdf2
	$(ASAN_ENV) ./test_pbkdf2

LINK_SRC = ../../src/LineAssembler.cpp ../../src/ManagementPolicy.cpp

test_link: test_link.cpp $(LINK_SRC) ../../include/LineAssembler.h ../../include/ManagementPolicy.h
	$(CXX) $(CXXFLAGS) $(filter %.cpp,$^) -o $@

link: test_link
	$(ASAN_ENV) ./test_link

logic: test_security_logic
	$(ASAN_ENV) ./test_security_logic

STORAGE_SRC = test_storage.cpp mocks.cpp ../../src/Globals.cpp ../../src/Pbkdf2.cpp
STORAGE_FLAGS = -DARDUINO=10800 -I$(JSON)

test_storage: $(STORAGE_SRC) ../../src/StorageManager.cpp ../../include/StorageManager.h ../../src/Base32.cpp
	$(CXX) $(CXXFLAGS) $(STORAGE_FLAGS) $(STORAGE_SRC) ../../src/StorageManager.cpp ../../src/Base32.cpp -o $@ -lcrypto

storage: test_storage
	$(ASAN_ENV) ./test_storage

legacy/src/StorageManager.cpp:
	mkdir -p legacy/src legacy/include
	git show c600ca1:src/StorageManager.cpp > legacy/src/StorageManager.cpp
	git show c600ca1:include/StorageManager.h > legacy/include/StorageManager.h

test_storage_legacy: $(STORAGE_SRC) legacy/src/StorageManager.cpp
	$(CXX) -std=c++17 -g -O1 -Wno-attributes -DLEGACY_STORAGE -Ilegacy/include -Ishim -I../../include $(STORAGE_FLAGS) $(STORAGE_SRC) legacy/src/StorageManager.cpp -o $@ -lcrypto

storage-legacy: test_storage_legacy
	./test_storage_legacy

clean:
	rm -rf fuzz_cbor fuzz_cbor_lf test_cbor_strict test_ble test_nfc test_pbkdf2 test_link test_mldsa test_security_logic test_storage test_storage_legacy legacy

CC ?= gcc
MLDSA_LIB = ../../lib/mldsa-native
MLDSA_FLAGS = -std=c11 -g -O2 -Wall -Wextra -Wno-unused-parameter -I../../include -I$(MLDSA_LIB)/mldsa $(SAN)

test_mldsa: test_mldsa.c ../../include/MlDsa.h $(wildcard $(MLDSA_LIB)/build/* $(MLDSA_LIB)/mldsa/*)
	$(CC) $(MLDSA_FLAGS) test_mldsa.c $(MLDSA_LIB)/build/mldsa_all.c -o $@

mldsa: test_mldsa
	$(ASAN_ENV) ./test_mldsa
