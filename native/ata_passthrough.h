#ifndef DISKPROBE_ATA_PASSTHROUGH_H
#define DISKPROBE_ATA_PASSTHROUGH_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int dp_ata_identify(int fd, uint16_t out[256]);

int dp_ata_read_log_ext(int fd, uint8_t log_address, uint8_t page,
                        uint16_t count, uint8_t *out, size_t out_len);

int dp_ata_read_native_max(int fd, uint64_t *native_lba);

int dp_ata_dco_identify(int fd, uint8_t *out, size_t out_len);

int dp_ata_smart_read_data(int fd, uint8_t *out, size_t out_len);

int dp_ata_smart_read_thresholds(int fd, uint8_t *out, size_t out_len);

int dp_nvme_get_log(int fd, uint32_t nsid, uint8_t log_id,
                    uint32_t offset, uint32_t len, uint8_t *out);

int dp_nvme_identify(int fd, uint32_t nsid, uint8_t cns,
                     uint8_t *out, uint32_t len);

#ifdef __cplusplus
}
#endif

#endif