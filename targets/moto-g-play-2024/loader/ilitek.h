/* Fogona TXD ILI9883C, RETCA -23. Uses the loader's GENI transfer and delay
 * routines. Protocol reference: Motorola's ilitek_v3_mmi (see the board guide).
 * Only internal RAM is programmed. No flash commands or DMA engine setup. */
#pragma once

#define ILI_FW_VERSION 0x84280400u
#define ILI_IRAM_SIZE  0x16200u
#define ILI_CHUNK      128u

/* ICE mode uses a little-endian 24-bit address. A read clocks its data
 * immediately after 0x83, unlike the three-byte prefix in application mode. */
static int ili_write(u64 spi, u32 addr, const u8 *src, u32 n) {
    u8 tx[5 + ILI_CHUNK];
    if (n > ILI_CHUNK) return -1;
    tx[0] = 0x82;
    tx[1] = 0x25;
    tx[2] = (u8)addr;
    tx[3] = (u8)(addr >> 8);
    tx[4] = (u8)(addr >> 16);
    for (u32 i = 0; i < n; i++) tx[5 + i] = src[i];
    return geni_spi_xfer(spi, 0, tx, n + 5, 0, 0);
}

static int ili_read(u64 spi, u32 addr, u8 *dst, u32 n) {
    u8 tx[1 + ILI_CHUNK] = {0x83}, rx[1 + ILI_CHUNK];
    if (n > ILI_CHUNK || ili_write(spi, addr, 0, 0)) return -1;
    if (geni_spi_xfer(spi, 0, tx, n + 1, rx, n + 1)) return -1;
    for (u32 i = 0; i < n; i++) dst[i] = rx[i + 1];
    return 0;
}

static int ili_check_version(u64 spi) {
    /* READ_DATA_CTRL, GET_FW_VERSION, then the nine-byte P5 reply. */
    const u8 select[] = {0x82, 0, 2, 0xf6, 0x21};
    const u8 query[] = {0x82, 0, 1, 0x21};
    u8 tx[12] = {0x83}, rx[12];
    if (geni_spi_xfer(spi, 0, select, sizeof(select), 0, 0)) return -1;
    delay_us(1000);
    if (geni_spi_xfer(spi, 0, query, sizeof(query), 0, 0)) return -1;
    delay_us(1000);
    /* INT can pulse before we see it. Bound the wait and verify the reply. */
    for (u32 i = 0; i < 200 && (mmio_r32(0x00550004ul) & 1); i++) delay_us(100);
    if (geni_spi_xfer(spi, 0, tx, sizeof(tx), rx, sizeof(rx))) return -1;
    if (rx[1] != 0xa3 || rx[3] != 0x21) return -1;
    u32 version = (u32)rx[4] << 24 | (u32)rx[5] << 16 | (u32)rx[6] << 8 | rx[7];
    logx("touch: ilitek fw  ", version);
    return version == ILI_FW_VERSION ? 0 : -1;
}

/* Return a live PID only after readback of every byte and a version reply.
 * On an incomplete write, leave the controller stopped until hardware reset. */
static u32 ili_boot(u64 spi, const u8 *fw, u64 size) {
    if (size != ILI_IRAM_SIZE) return 0;
    const u8 enter[] = {0x82, 0x25, 0x62, 0x10, 0x18};
    const u8 leave[] = {0x82, 0x1b, 0x62, 0x10, 0x18};
    u8 id[4];
    if (geni_spi_xfer(spi, 0, enter, sizeof(enter), 0, 0)) return 0;
    if (ili_read(spi, 0x4009c, id, sizeof(id))) return 0;
    u32 pid = (u32)id[3] << 24 | (u32)id[2] << 16 | (u32)id[1] << 8 | id[0];
    logx("touch: ilitek pid ", pid);
    if (pid >> 16 != 0x9883u) {
        geni_spi_xfer(spi, 0, leave, sizeof(leave), 0, 0);
        return 0;
    }

    /* The -23 file's AF application, data and tuning blocks, with the two
     * B0 destination overrides. Read back after all writes to catch aliasing. */
    static const struct { u32 offset, dest, size; } blocks[] = {
        {0,       0,       0x14000},
        {0x14000, 0x20200, 0x02000},
        {0x16000, 0x20000, 0x00200},
    };
    u8 check[ILI_CHUNK];
    for (int verify = 0; verify < 2; verify++) {
        for (u32 b = 0; b < sizeof(blocks) / sizeof(blocks[0]); b++) {
            for (u32 i = 0; i < blocks[b].size; i += ILI_CHUNK) {
                u32 addr = blocks[b].dest + i;
                const u8 *src = fw + blocks[b].offset + i;
                if (!verify) {
                    if (ili_write(spi, addr, src, ILI_CHUNK)) return 0;
                } else {
                    if (ili_read(spi, addr, check, ILI_CHUNK)) return 0;
                    for (u32 j = 0; j < ILI_CHUNK; j++) {
                        if (check[j] != src[j]) {
                            logx("touch: iram error ", addr + j);
                            return 0;
                        }
                    }
                }
            }
        }
    }
    /* Whole-chip reset without flash. This reset leaves ICE mode. */
    const u8 prepare[] = {0x78, 0x98, 0x00, 0xa0};
    const u8 restart[] = {0x78, 0x98, 0x01, 0xa0};
    if (ili_write(spi, 0x40050, prepare, sizeof(prepare)) ||
        ili_write(spi, 0x40050, restart, sizeof(restart))) return 0;
    delay_us(30000); /* 10 ms reset edge delay and 20 ms for application start. */
    return ili_check_version(spi) == 0 ? pid : 0;
}
