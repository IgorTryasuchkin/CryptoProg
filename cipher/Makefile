CXX      ?= g++
CXXFLAGS ?= -std=c++11 -O2 -Wall -Wextra
LDLIBS   = -lcryptopp

TARGET = cipher
SRC    = cipher.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
