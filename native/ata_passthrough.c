#include "ata_passthrough.h"

#include <string.h>

#ifdef __linux__

#include <scsi/sg.h>
#include <sys/ioctl.h>
#include <linux/nvme_ioctl.h>

/*
 * Issue a SCSI command via SG_IO and normalise the result:
 *   0   success (SCSI status GOOD, no host error)
 *  -1   ioctl failure
 *  -2   SCSI/host error (CHECK CONDITION etc.)
 *
 * Returning non-zero for CHECK CONDITION is essential: otherwise callers
 * happily parse uninitialised buffers as SMART/FARM/IDENTIFY data.
 */
static int dp_sg_io(int fd, const uint8_t *cdb, unsigned cdb_len,
                    void *buf, size_t len, int direction) {
    struct sg_io_hdr h;
    uint8_t sense[64];
    memset(sense, 0, sizeof(sense));
    memset(&h, 0, sizeof(h));
    h.interface_id    = 'S';
    h.cmdp            = (unsigned char *)cdb;
    h.cmd_len         = cdb_len;
    h.dxferp          = buf;
    h.dxfer_len       = (unsigned)len;
    h.dxfer_direction = direction;
    h.sbp             = sense;
    h.mx_sb_len       = sizeof(sense);
    h.timeout         = 30000;

    if (ioctl(fd, SG_IO, &h) != 0) return -1;
    if (h.status != 0 || h.host_status != 0) return -2;
    return 0;
}

/*
 * Build an ATA PASS-THROUGH(16) CDB (SAT-2, opcode 0x85).
 *
 * Register layout (see smartmontools scsiata.cpp / SAT-3):
 *   cdb[1]  protocol(6:1) | extend(0)     -- protocol 4 = PIO data-in
 *   cdb[2]  ck_cond(5) | t_dir(3) | byte_block(2) | t_length(1:0) = 2
 *   cdb[3]  features (15:8)    cdb[4]  features (7:0)
 *   cdb[5]  sector_count (15:8) cdb[6] sector_count (7:0)
 *   cdb[7]  lba_low (15:8)      cdb[8]  lba_low (7:0)
 *   cdb[9]  lba_mid (15:8)      cdb[10] lba_mid (7:0)
 *   cdb[11] lba_high (15:8)     cdb[12] lba_high (7:0)
 *   cdb[13] device              cdb[14] command    cdb[15] control
 */
static void dp_build_ata16(uint8_t cdb[16], uint8_t cmd, int extend, int ck_cond,
                           uint16_t features, uint16_t sector_count,
                           uint16_t lba_low, uint16_t lba_mid, uint16_t lba_high,
                           uint8_t device) {
    memset(cdb, 0, 16);
    cdb[0]  = 0x85;                                   /* ATA PASS-THROUGH(16) */
    cdb[1]  = (uint8_t)((4 << 1) | (extend ? 1 : 0)); /* PIO data-in */
    cdb[2]  = (uint8_t)((ck_cond ? 0x20 : 0) | 0x0E);/* T_DIR=1, blocks, T_LENGTH=2 */
    cdb[3]  = (uint8_t)(features >> 8);
    cdb[4]  = (uint8_t)(features & 0xff);
    cdb[5]  = (uint8_t)(sector_count >> 8);
    cdb[6]  = (uint8_t)(sector_count & 0xff);
    cdb[7]  = (uint8_t)(lba_low >> 8);
    cdb[8]  = (uint8_t)(lba_low & 0xff);
    cdb[9]  = (uint8_t)(lba_mid >> 8);
    cdb[10] = (uint8_t)(lba_mid & 0xff);
    cdb[11] = (uint8_t)(lba_high >> 8);
    cdb[12] = (uint8_t)(lba_high & 0xff);
    cdb[13] = device;
    cdb[14] = cmd;
    cdb[15] = 0;
}

int dp_ata_identify(int fd, uint16_t out[256]) {
    uint8_t cdb[16];
    dp_build_ata16(cdb, 0xEC, 0, 0, 0, 1, 0, 0, 0, 0xA0);
    return dp_sg_io(fd, cdb, 16, out, 512, SG_DXFER_FROM_DEV);
}

int dp_ata_read_log_ext(int fd, uint8_t log_address, uint8_t page,
                        uint16_t count, uint8_t *out, size_t out_len) {
    if (!out || count == 0 || out_len < (size_t)count * 512) return -1;
    /*
     * READ LOG EXT (ACS): the log address goes in LBA low and the page
     * number in LBA mid; Features stays zero. This matches libata's
     * ata_read_log_page() and smartmontools' ataReadLogExt(). The command
     * is 48-bit, so `extend` is set and the 16-bit sector count register
     * can carry counts above 255.
     */
    uint8_t cdb[16];
    dp_build_ata16(cdb, 0x2F, 1, 0, 0, count, log_address, page, 0, 0xE0);
    return dp_sg_io(fd, cdb, 16, out, (size_t)count * 512, SG_DXFER_FROM_DEV);
}

/*
 * READ NATIVE MAX ADDRESS EXT (0x27) reports the 48-bit native maximum LBA
 * through the ATA Return Descriptor (0x09) in descriptor-format sense data.
 * CK_COND must be set so the SAT layer returns that descriptor.
 *
 * Descriptor layout (SAT-2, see smartmontools scsiata.cpp):
 *   d[0]=0x09 d[1]=0x0C d[2]=extend d[3]=error
 *   d[4]=sector_count_hi d[5]=sector_count_lo
 *   d[6]=lba_low_hi  d[7]=lba_low_lo
 *   d[8]=lba_mid_hi  d[9]=lba_mid_lo
 *   d[10]=lba_high_hi d[11]=lba_high_lo
 *   d[12]=device d[13]=status
 */
int dp_ata_read_native_max(int fd, uint64_t *native_lba) {
    if (!native_lba) return -1;

    uint8_t cdb[16];
    dp_build_ata16(cdb, 0x27, 1, 1, 0, 0, 0, 0, 0, 0xE0);

    uint8_t sense[64];
    struct sg_io_hdr h;
    memset(&h, 0, sizeof(h));
    memset(sense, 0, sizeof(sense));
    h.interface_id    = 'S';
    h.cmdp            = cdb;
    h.cmd_len         = 16;
    h.dxfer_direction = SG_DXFER_NONE;
    h.sbp             = sense;
    h.mx_sb_len       = sizeof(sense);
    h.timeout         = 30000;

    if (ioctl(fd, SG_IO, &h) != 0) return -1;

    /* Descriptor sense data starts with an 8-byte header; the ATA Return
     * Descriptor follows at offset 8. */
    if (h.sb_len_wr >= 22 &&
        (sense[0] & 0x7F) == 0x72 &&
        sense[8] == 0x09 && sense[9] == 0x0C) {
        const uint8_t *d = sense + 8;
        /* Current task-file bytes are low-order; previous bytes are high-order. */
        *native_lba = ((uint64_t)d[7])       |
                      ((uint64_t)d[9]  << 8) |
                      ((uint64_t)d[11] << 16) |
                      ((uint64_t)d[6]  << 24) |
                      ((uint64_t)d[8]  << 32) |
                      ((uint64_t)d[10] << 40);
        return 0;
    }
    return -2;
}

int dp_ata_dco_identify(int fd, uint8_t *out, size_t out_len) {
    if (!out || out_len < 512) return -1;
    /* DEVICE CONFIGURATION IDENTIFY: features = 0xC2. */
    uint8_t cdb[16];
    dp_build_ata16(cdb, 0xB1, 0, 0, 0xC2, 1, 0, 0, 0, 0xA0);
    return dp_sg_io(fd, cdb, 16, out, 512, SG_DXFER_FROM_DEV);
}

int dp_ata_smart_read_data(int fd, uint8_t *out, size_t out_len) {
    if (!out || out_len < 512) return -1;
    /* SMART READ DATA: features=0xD0; LBA mid/low carry the mandatory
     * 0x4F/0xC2 cylinder signature (SFF-8035i). */
    uint8_t cdb[16];
    dp_build_ata16(cdb, 0xB0, 0, 0, 0xD0, 1, 0, 0x4F, 0xC2, 0xA0);
    return dp_sg_io(fd, cdb, 16, out, 512, SG_DXFER_FROM_DEV);
}

int dp_ata_smart_read_thresholds(int fd, uint8_t *out, size_t out_len) {
    if (!out || out_len < 512) return -1;
    uint8_t cdb[16];
    dp_build_ata16(cdb, 0xB0, 0, 0, 0xD1, 1, 0, 0x4F, 0xC2, 0xA0);
    return dp_sg_io(fd, cdb, 16, out, 512, SG_DXFER_FROM_DEV);
}

int dp_nvme_get_log(int fd, uint32_t nsid, uint8_t log_id,
                    uint32_t offset, uint32_t len, uint8_t *out) {
    if (!out || len < 4) return -1;
    struct nvme_admin_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode   = 0x02;   /* Get Log Page */
    cmd.nsid     = nsid;
    cmd.addr     = (uint64_t)(uintptr_t)out;
    cmd.data_len = len;

    /* CDW10: LID (7:0) | NUMDL (31:16); CDW11: NUMDU; CDW12/13: offset. */
    uint32_t numd = (len / 4) - 1;
    cmd.cdw10 = (uint32_t)log_id | ((numd & 0xFFFF) << 16);
    cmd.cdw11 = (numd >> 16) & 0xFFFF;
    cmd.cdw12 = offset;
    cmd.cdw13 = 0;

    cmd.timeout_ms = 10000;
    return ioctl(fd, NVME_IOCTL_ADMIN_CMD, &cmd);
}

int dp_nvme_identify(int fd, uint32_t nsid, uint8_t cns,
                     uint8_t *out, uint32_t len) {
    if (!out || len < 4096) return -1;
    struct nvme_admin_cmd cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode   = 0x06;   /* Identify */
    cmd.nsid     = nsid;
    cmd.addr     = (uint64_t)(uintptr_t)out;
    cmd.data_len = len;
    cmd.cdw10    = cns;
    cmd.timeout_ms = 10000;
    return ioctl(fd, NVME_IOCTL_ADMIN_CMD, &cmd);
}

#else  /* !__linux__: keep the symbols so the header stays linkable. */

int dp_ata_identify(int fd, uint16_t out[256]) {
    (void)fd; (void)out; return -1;
}

int dp_ata_read_log_ext(int fd, uint8_t log_address, uint8_t page,
                        uint16_t count, uint8_t *out, size_t out_len) {
    (void)fd; (void)log_address; (void)page; (void)count;
    (void)out; (void)out_len; return -1;
}

int dp_ata_read_native_max(int fd, uint64_t *native_lba) {
    (void)fd; (void)native_lba; return -1;
}

int dp_ata_dco_identify(int fd, uint8_t *out, size_t out_len) {
    (void)fd; (void)out; (void)out_len; return -1;
}

int dp_ata_smart_read_data(int fd, uint8_t *out, size_t out_len) {
    (void)fd; (void)out; (void)out_len; return -1;
}

int dp_ata_smart_read_thresholds(int fd, uint8_t *out, size_t out_len) {
    (void)fd; (void)out; (void)out_len; return -1;
}

int dp_nvme_get_log(int fd, uint32_t nsid, uint8_t log_id,
                    uint32_t offset, uint32_t len, uint8_t *out) {
    (void)fd; (void)nsid; (void)log_id; (void)offset; (void)len; (void)out;
    return -1;
}

int dp_nvme_identify(int fd, uint32_t nsid, uint8_t cns,
                     uint8_t *out, uint32_t len) {
    (void)fd; (void)nsid; (void)cns; (void)out; (void)len; return -1;
}

#endif
