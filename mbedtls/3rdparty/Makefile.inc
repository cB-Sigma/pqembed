# pqembed inside Mbed TLS (see CMakeLists.txt beside this file).
PQEMBED_DIR := $(THIRDPARTY_DIR)/pqembed

THIRDPARTY_INCLUDES+=-I$(PQEMBED_DIR)/include

THIRDPARTY_CRYPTO_OBJECTS+= \
	$(PQEMBED_DIR)/src/pqembed_mlkem.o

# Private include paths for this one object. A target-specific variable, not
# a rule: a rule here would become the library Makefile's default goal.
$(PQEMBED_DIR)/src/pqembed_mlkem.o: LOCAL_CFLAGS += -I$(PQEMBED_DIR)/src \
	-I$(PQEMBED_DIR)/third_party/mlkem-native/mlkem
