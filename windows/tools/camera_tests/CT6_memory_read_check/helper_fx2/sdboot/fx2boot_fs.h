/*
 * fx2boot_fs.h: read-only FAT16 / FAT32 / exFAT SD card settings reader for FX2 1.01 sdboot.
 *
 * Strictly obeys AGENTS.md §§ 1, 2, 4:
 *   - Opens /dev/mmcb1 or /dev/mmcb with O_RDONLY | O_NOFOLLOW only; zero mount syscalls.
 *   - Never touches /dev/mmcb-char (the controller stub stays present with no card).
 *   - Checks FX2BOOT/SETTINGS.TXT first, then root FX2BOOT.TXT.
 *   - Handles FAT16 2-byte FAT chains, FAT32 chains, and exFAT NoFatChain (flag bit 1 = 0x02).
 *   - Enforces SD_FILE_CAP (256 bytes) and exact byte-length plan matching (rejects embedded NULs
 *     and any unrecognized content without triggering removal).
 */
#ifndef FX2BOOT_FS_H
#define FX2BOOT_FS_H

#include "fx2boot_sys.h"
#include "fx2boot_plans.h"

#define SD_FILE_CAP 256

static u16 le16(const u8 *p) { return (u16)p[0] | ((u16)p[1] << 8); }
static u32 le32(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }
static u64 le64(const u8 *p) { return (u64)le32(p) | ((u64)le32(p + 4) << 32); }
static char upcase(char c) { return (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c; }

static const struct fx2boot_plan *match_plan_bytes(const u8 *raw, u64 len)
{
    u64 a = 0, b = len;
    while (a < b && (raw[a] == ' ' || raw[a] == '\t' || raw[a] == '\r' || raw[a] == '\n')) a++;
    while (b > a && (raw[b - 1] == ' ' || raw[b - 1] == '\t' || raw[b - 1] == '\r' || raw[b - 1] == '\n')) b--;
    u64 n = b - a;
    if (n == 0 || n > 31) return 0;
    for (u64 i = 0; i < n; i++) {
        if (raw[a + i] == 0) return 0;
    }
    for (u64 i = 0; i < sizeof fx2boot_plans / sizeof fx2boot_plans[0]; i++) {
        const char *nm = fx2boot_plans[i].name;
        if (slen(nm) == n && same(raw + a, (const u8 *)nm, n)) return &fx2boot_plans[i];
    }
    return 0;
}

static int pread_exact(int fd, u8 *dst, u64 n, u64 off)
{
    u64 got = 0;
    while (got < n) {
        i64 r = sys_pread(fd, dst + got, n - got, off + got);
        if (r <= 0) return 0;
        got += (u64)r;
    }
    return 1;
}

static u8 sd_dir[4096];

static int exfat_find_in_dir(int fd, u64 heap_off, u64 fat_off, u64 clus_bytes, u32 clus_cnt,
                             u32 dir_clus, int nofat, u64 byte_len,
                             const char *want, u8 want_len, int want_dir,
                             u32 *out_clus, u64 *out_len, int *out_nofat)
{
    u32 clus = dir_clus;
    u64 left_clus = nofat ? ((byte_len + clus_bytes - 1) / clus_bytes) : 0;
    int in_file = 0, expect_stream = 0, name_ok = 0, item_nofat = 0;
    u32 first_clus = 0; u64 data_len = 0; u8 name_pos = 0, name_len = 0, want_sec = 0;
    for (u32 hop = 0; hop < 64 && clus >= 2 && clus - 2 < clus_cnt; hop++) {
        u64 coff = heap_off + (u64)(clus - 2) * clus_bytes;
        for (u64 off = 0; off < clus_bytes; off += sizeof sd_dir) {
            u64 chunk = clus_bytes - off;
            if (chunk > sizeof sd_dir) chunk = sizeof sd_dir;
            if (!pread_exact(fd, sd_dir, chunk, coff + off)) return 0;
            for (u64 e = 0; e + 32 <= chunk; e += 32) {
                const u8 *ent = sd_dir + e;
                if (ent[0] == 0x00) return 0;
                if (ent[0] == 0x85) {
                    u16 attr = le16(ent + 4);
                    in_file = (want_dir ? ((attr & 0x10) != 0) : ((attr & 0x10) == 0)) && ent[1] >= 2;
                    want_sec = ent[1];
                    expect_stream = 1; name_ok = 0; name_pos = 0; name_len = 0;
                    first_clus = 0; data_len = 0; item_nofat = 0;
                } else if (ent[0] == 0xC0 && in_file && expect_stream) {
                    expect_stream = 0;
                    item_nofat = (ent[1] >> 1) & 1;     /* exFAT NoFatChain flag (0x02) */
                    name_len = ent[3];
                    first_clus = le32(ent + 20);
                    data_len = le64(ent + 24);
                    name_ok = (name_len == want_len);
                    if (want_sec > 0) want_sec--;
                } else if (ent[0] == 0xC1 && in_file && !expect_stream && name_ok) {
                    for (int k = 0; k < 15 && name_pos < name_len; k++) {
                        u16 ch = le16(ent + 2 + 2 * k);
                        if (ch > 0x7F || upcase((char)ch) != want[name_pos]) { name_ok = 0; break; }
                        name_pos++;
                    }
                    if (want_sec > 0) want_sec--;
                    if (name_ok && name_pos == want_len && want_sec == 0) {
                        *out_clus = first_clus;
                        *out_len = data_len;
                        *out_nofat = item_nofat;
                        return 1;
                    }
                } else {
                    in_file = 0;
                }
            }
        }
        if (nofat) {
            if (left_clus <= 1) break;
            left_clus--;
            clus++;
        } else {
            u8 nxt[4];
            if (!pread_exact(fd, nxt, 4, fat_off + (u64)clus * 4ULL)) return 0;
            u32 nc = le32(nxt);
            if (nc < 2 || nc >= 0xFFFFFFF7U) break;
            clus = nc;
        }
    }
    return 0;
}

static int fat_match_83(const u8 *ent, const char *want83, int want_dir)
{
    if (ent[0] == 0xE5 || ent[0x0B] == 0x0F || (ent[0x0B] & 0x08)) return 0;
    if (want_dir) { if (!(ent[0x0B] & 0x10)) return 0; }
    else { if (ent[0x0B] & 0x10) return 0; }
    for (int k = 0; k < 11; k++) if (upcase((char)ent[k]) != want83[k]) return 0;
    return 1;
}

static int fat16_scan_root(int fd, u64 root_off, u64 root_bytes, const char *want83, int want_dir,
                           u32 *out_clus, u32 *out_sz)
{
    for (u64 off = 0; off < root_bytes; off += sizeof sd_dir) {
        u64 chunk = root_bytes - off;
        if (chunk > sizeof sd_dir) chunk = sizeof sd_dir;
        if (!pread_exact(fd, sd_dir, chunk, root_off + off)) return 0;
        for (u64 e = 0; e + 32 <= chunk; e += 32) {
            const u8 *ent = sd_dir + e;
            if (ent[0] == 0x00) return 0;
            if (fat_match_83(ent, want83, want_dir)) {
                *out_clus = le16(ent + 0x1A);
                *out_sz = le32(ent + 0x1C);
                return 1;
            }
        }
    }
    return 0;
}

static int fat_scan_dir_cluster(int fd, u64 fat_off, u64 data_off, u64 clus_bytes, u32 clus,
                                int is_fat32, const char *want83, int want_dir,
                                u32 *out_clus, u32 *out_sz)
{
    u32 eoc = is_fat32 ? 0x0FFFFFF7U : 0xFFF7U;
    for (u32 hop = 0; hop < 64 && clus >= 2 && clus < eoc; hop++) {
        u64 coff = data_off + (u64)(clus - 2) * clus_bytes;
        for (u64 off = 0; off < clus_bytes; off += sizeof sd_dir) {
            u64 chunk = clus_bytes - off;
            if (chunk > sizeof sd_dir) chunk = sizeof sd_dir;
            if (!pread_exact(fd, sd_dir, chunk, coff + off)) return 0;
            for (u64 e = 0; e + 32 <= chunk; e += 32) {
                const u8 *ent = sd_dir + e;
                if (ent[0] == 0x00) return 0;
                if (fat_match_83(ent, want83, want_dir)) {
                    *out_clus = (is_fat32 ? ((u32)le16(ent + 0x14) << 16) : 0) | le16(ent + 0x1A);
                    *out_sz = le32(ent + 0x1C);
                    return 1;
                }
            }
        }
        if (is_fat32) {
            u8 nxt[4];
            if (!pread_exact(fd, nxt, 4, fat_off + (u64)clus * 4ULL)) return 0;
            clus = le32(nxt) & 0x0FFFFFFFU;
        } else {
            u8 nxt[2];
            if (!pread_exact(fd, nxt, 2, fat_off + (u64)clus * 2ULL)) return 0;
            clus = le16(nxt);
        }
    }
    return 0;
}

static const struct fx2boot_plan *read_plan_from_fd(int fd, int allow_mbr)
{
    static u8 sec[4096], fbuf[SD_FILE_CAP + 4];
    u64 part_off = 0;
    if (!pread_exact(fd, sec, 512, 0)) return 0;
    if (allow_mbr) {
        int looks_vbr = (sec[0] == 0xEB || sec[0] == 0xE9)
            && (same(sec + 3, (const u8 *)"EXFAT   ", 8)
                || same(sec + 0x52, (const u8 *)"FAT32   ", 8)
                || same(sec + 0x36, (const u8 *)"FAT", 3));
        if (!looks_vbr) {
            if (sec[510] != 0x55 || sec[511] != 0xAA) return 0;
            u8 ptype = sec[0x1C2];
            u32 lba = le32(sec + 0x1C6);
            if (!ptype || !lba) return 0;
            part_off = (u64)lba * 512ULL;
            if (!pread_exact(fd, sec, 512, part_off)) return 0;
        }
    }

    /* exFAT */
    if (same(sec + 3, (const u8 *)"EXFAT   ", 8)) {
        u8 bps_s = sec[0x6C], spc_s = sec[0x6D];
        if (bps_s < 9 || bps_s > 12 || bps_s + spc_s > 25) return 0;
        u64 clus_bytes = 1ULL << (bps_s + spc_s);
        u64 fat_off = part_off + ((u64)le32(sec + 0x50) << bps_s);
        u64 heap_off = part_off + ((u64)le32(sec + 0x58) << bps_s);
        u32 clus_cnt = le32(sec + 0x5C);
        u32 root_clus = le32(sec + 0x60);
        u32 sub_clus = 0, fclus = 0;
        u64 sub_len = 0, flen = 0;
        int sub_nofat = 0, file_nofat = 0;
        if (exfat_find_in_dir(fd, heap_off, fat_off, clus_bytes, clus_cnt, root_clus, 0, 0, "FX2BOOT", 7, 1, &sub_clus, &sub_len, &sub_nofat)
            && sub_clus >= 2 && sub_clus - 2 < clus_cnt
            && exfat_find_in_dir(fd, heap_off, fat_off, clus_bytes, clus_cnt, sub_clus, sub_nofat, sub_len, "SETTINGS.TXT", 12, 0, &fclus, &flen, &file_nofat)) {
            if (flen == 0 || flen > SD_FILE_CAP || fclus < 2 || fclus - 2 >= clus_cnt) return 0;
            if (!pread_exact(fd, fbuf, flen, heap_off + (u64)(fclus - 2) * clus_bytes)) return 0;
            return match_plan_bytes(fbuf, flen);
        }
        if (exfat_find_in_dir(fd, heap_off, fat_off, clus_bytes, clus_cnt, root_clus, 0, 0, "FX2BOOT.TXT", 11, 0, &fclus, &flen, &file_nofat)) {
            if (flen == 0 || flen > SD_FILE_CAP || fclus < 2 || fclus - 2 >= clus_cnt) return 0;
            if (!pread_exact(fd, fbuf, flen, heap_off + (u64)(fclus - 2) * clus_bytes)) return 0;
            return match_plan_bytes(fbuf, flen);
        }
        return 0;
    }

    /* FAT16 / FAT32 */
    u16 bps = le16(sec + 0x0B);
    u8 spc = sec[0x0D];
    if (bps < 512 || bps > 4096 || (bps & (bps - 1)) || spc == 0 || (spc & (spc - 1))) return 0;
    u16 rsvd = le16(sec + 0x0E);
    u8 nfats = sec[0x10];
    u16 root_ents = le16(sec + 0x11);
    u32 fatsz = le16(sec + 0x16);
    if (!fatsz) fatsz = le32(sec + 0x24);
    if (!nfats || !fatsz) return 0;
    u64 fat_off = part_off + (u64)rsvd * bps;
    u64 root_off = fat_off + (u64)nfats * fatsz * bps;
    u64 root_bytes = (u64)root_ents * 32ULL;
    u64 root_secs = (root_bytes + bps - 1) / bps;
    u64 data_off = root_off + root_secs * bps;
    u64 clus_bytes = (u64)bps * spc;
    static const char want_dir83[] = "FX2BOOT    ";
    static const char want_set83[] = "SETTINGSTXT";
    static const char want_top83[] = "FX2BOOT TXT";
    u32 sub_clus = 0, sub_sz = 0, fclus = 0, fsz = 0;

    if (root_ents != 0) {
        if (fat16_scan_root(fd, root_off, root_secs * bps, want_dir83, 1, &sub_clus, &sub_sz)
            && sub_clus >= 2
            && fat_scan_dir_cluster(fd, fat_off, data_off, clus_bytes, sub_clus, 0, want_set83, 0, &fclus, &fsz)) {
            if (fsz == 0 || fsz > SD_FILE_CAP || fclus < 2) return 0;
            if (!pread_exact(fd, fbuf, fsz, data_off + (u64)(fclus - 2) * clus_bytes)) return 0;
            return match_plan_bytes(fbuf, fsz);
        }
        if (fat16_scan_root(fd, root_off, root_secs * bps, want_top83, 0, &fclus, &fsz)) {
            if (fsz == 0 || fsz > SD_FILE_CAP || fclus < 2) return 0;
            if (!pread_exact(fd, fbuf, fsz, data_off + (u64)(fclus - 2) * clus_bytes)) return 0;
            return match_plan_bytes(fbuf, fsz);
        }
        return 0;
    }

    u32 root_clus = le32(sec + 0x2C);
    if (fat_scan_dir_cluster(fd, fat_off, data_off, clus_bytes, root_clus, 1, want_dir83, 1, &sub_clus, &sub_sz)
        && sub_clus >= 2
        && fat_scan_dir_cluster(fd, fat_off, data_off, clus_bytes, sub_clus, 1, want_set83, 0, &fclus, &fsz)) {
        if (fsz == 0 || fsz > SD_FILE_CAP || fclus < 2) return 0;
        if (!pread_exact(fd, fbuf, fsz, data_off + (u64)(fclus - 2) * clus_bytes)) return 0;
        return match_plan_bytes(fbuf, fsz);
    }
    if (fat_scan_dir_cluster(fd, fat_off, data_off, clus_bytes, root_clus, 1, want_top83, 0, &fclus, &fsz)) {
        if (fsz == 0 || fsz > SD_FILE_CAP || fclus < 2) return 0;
        if (!pread_exact(fd, fbuf, fsz, data_off + (u64)(fclus - 2) * clus_bytes)) return 0;
        return match_plan_bytes(fbuf, fsz);
    }
    return 0;
}

static int sd_node_present(const char *path)
{
    u8 probe[512];
    i64 fd = sys_open(path, O_RDONLY | O_NOFOLLOW, 0);
    if (fd < 0) return 0;
    i64 r = sys_pread(fd, probe, sizeof probe, 0);
    sys_close(fd);
    return r == (i64)sizeof probe;
}

static int sd_present_now(void)
{
    return sd_node_present("/dev/mmcb1") || sd_node_present("/dev/mmcb");
}

static const struct fx2boot_plan *read_sd_plan(void)
{
    static const char *const nodes[] = { "/dev/mmcb1", "/dev/mmcb" };
    for (u64 i = 0; i < sizeof nodes / sizeof nodes[0]; i++) {
        i64 fd = sys_open(nodes[i], O_RDONLY | O_NOFOLLOW, 0);
        if (fd >= 0) {
            const struct fx2boot_plan *p = read_plan_from_fd((int)fd, 1);
            sys_close(fd);
            if (p) return p;
        }
    }
    return 0;
}

#endif
