CC      = gcc
CFLAGS  = -Wall -Wextra -g
LDLIBS  = -lpcap
TARGET  = sniff

all: $(TARGET)

$(TARGET): sniff.c myheader.h
	$(CC) $(CFLAGS) -o $(TARGET) sniff.c $(LDLIBS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
