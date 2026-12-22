/* Host test of the shipped Ilitek loader with an in-memory SPI controller. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint8_t u8;

static u32 mmio_r32(u64 addr) { assert(addr == 0x00550004); return 1; }
static void logx(const char *s, u64 v) { (void)s; (void)v; }
static void delay_us(u64 us) { (void)us; }
static int geni_spi_xfer(u64 spi, u32 cs, const u8 *tx, u32 n, u8 *rx, u32 r);

#include "loader/ilitek.h"

enum fault { NONE, OTHER_CHIP, TX_ERROR, RX_ERROR, CORRUPT, BAD_ACK, WRONG_VERSION };
static struct {
    u8 ram[0x22200];
    u32 address, written, read, resets, commands;
    enum fault fault;
} mock;

static int geni_spi_xfer(u64 spi, u32 cs, const u8 *tx, u32 n, u8 *rx, u32 r) {
    assert(spi == 1 && cs == 0);
    if (mock.commands++ == 0) {
        assert(!r && n == 5 && !memcmp(tx, "\x82\x25\x62\x10\x18", 5));
    } else if (mock.resets == 2) {
        if (!r && n == 5) {
            assert(!memcmp(tx, "\x82\x00\x02\xf6\x21", 5));
        } else if (!r) {
            assert(n == 4 && !memcmp(tx, "\x82\x00\x01\x21", 4));
        } else {
            assert(n == 12 && r == n && tx[0] == 0x83);
            memset(rx, 0, r);
            rx[1] = mock.fault == BAD_ACK ? 0 : 0xa3;
            rx[3] = 0x21;
            rx[4] = 0x84;
            rx[5] = 0x28;
            rx[6] = mock.fault == WRONG_VERSION ? 5 : 4;
        }
    } else if (r) {
        assert(r == n && tx[0] == 0x83);
        if (mock.address == 0x4009c) {
            assert(r == 5);
            memcpy(rx, "\x00\x34\x12\x83\x98", 5);
            if (mock.fault == OTHER_CHIP) rx[3] = 0x82;
        } else {
            assert(mock.written == 0x16200);
            assert(mock.address + r - 1 <= sizeof(mock.ram));
            if (mock.fault == RX_ERROR) return -1;
            memcpy(rx + 1, mock.ram + mock.address, r - 1);
            if (mock.fault == CORRUPT && mock.address == 0x20000) rx[r - 1] ^= 1;
            mock.read += r - 1;
        }
    } else if (tx[1] == 0x1b) {
        assert(mock.fault == OTHER_CHIP && n == 5);
    } else {
        assert(n >= 5 && tx[0] == 0x82 && tx[1] == 0x25);
        u32 addr = tx[2] | (tx[3] << 8) | (tx[4] << 16);
        if (n == 5) {
            mock.address = addr;
        } else if (addr == 0x40050) {
            assert(mock.read == 0x16200 && n == 9);
            assert(tx[5] == 0x78 && tx[6] == 0x98 && tx[7] == mock.resets && tx[8] == 0xa0);
            mock.resets++;
        } else {
            assert(n <= 133 && addr + n - 5 <= sizeof(mock.ram));
            assert(addr < 0x14000 || addr >= 0x20000);
            if (mock.fault == TX_ERROR && addr == 0x20200) return -1;
            memcpy(mock.ram + addr, tx + 5, n - 5);
            mock.written += n - 5;
        }
    }
    return 0;
}

int main(void) {
    static u8 firmware[0x16200];
    for (u32 i = 0; i < sizeof(firmware); i++) firmware[i] = (u8)(i ^ (i >> 9));
    assert(!ili_boot(1, firmware, sizeof(firmware) - 1) && !mock.commands);
    assert(ili_boot(1, firmware, sizeof(firmware)) == 0x98831234);
    assert(mock.resets == 2);
    assert(!memcmp(mock.ram, firmware, 0x14000));
    assert(!memcmp(mock.ram + 0x20200, firmware + 0x14000, 0x2000));
    assert(!memcmp(mock.ram + 0x20000, firmware + 0x16000, 0x200));
    for (int fault = OTHER_CHIP; fault <= WRONG_VERSION; fault++) {
        memset(&mock, 0, sizeof(mock));
        mock.fault = (enum fault)fault;
        assert(!ili_boot(1, firmware, sizeof(firmware)));
        if (fault == OTHER_CHIP) assert(mock.written == 0);
        if (fault <= CORRUPT) assert(mock.resets == 0);
    }
    puts("Ilitek loader: RAM layout, readback, reset, version and failure paths passed");
    return 0;
}
