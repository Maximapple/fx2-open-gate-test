/* Per-target verified offsets for ILME-FX2 (Ver. 1.01).
 * libInfraMediaCommon.so SHA-256: 1c3dd77817a46348d5932dfc94e28256ed640f57a13628f85f44bf46059ba3d2
 * libInfraMediaConfig.so SHA-256: 756aa62554f970b7fbfd609d2a53008a3ecc80c608a98ef778baa399efcbebaf
 */
#pragma once
#include <stdint.h>

#define TARGET_LABEL                   "FX2 1.01"
#define TARGET_DAEMON_NAME             "fx2_usb_ssd_ram"
#define TARGET_LOG_PATH                "/tmp_wbshd/usb_ssd_ram.log"
#define TARGET_LOCK_PATH               "/tmp_wbshd/usb_ssd_ram.lock"
#define TARGET_BIN_PATH                "/tmp_wbshd/fx2_usb_ssd_ram"

/* Dual-slot body: redirect Slot 2 (0x1010 -> /nondev/rm2), keep Slot 1 (0x1000) untouched. */
#define TARGET_MEDIA_ID                0x1010u
#define TARGET_SLOT1_ID                0x1000u
#define TARGET_SLOT_FALLBACK           "/nondev/rm2"
#define TARGET_REQUIRE_DISTINCT_SLOT1  1
#define TARGET_SLOT_DESC               "Slot 2"

/* Tally IPC queue not independently verified on FX2 1.01: disabled. */
#define TARGET_HAS_VERIFIED_TALLY      0

/* libInfraMediaConfig.so */
#define MCFG_SINGLETON_PTR_OFF         0x0001c478ULL /* InfraMediaConfigMcmd::mp_infraIns */

/* libInfraMediaCommon.so */
#define MCMN_DEVINFO_PTR_OFF           0x00076610ULL
#define MCMN_DEVINFO_CNT_OFF           0x000765fcULL
#define MCMN_FN_SCSI_OPEN_OFF          0x0003f264ULL
#define MCMN_FN_RM_OPEN_OFF            0x0003c79cULL

/* Byte-verified 5-instruction RAM patch inside mcmn_drv_scsi_open -> "/dev/sda" @ 0x5184c */
#define MCMN_PATCH_ADRP_OFF            0x0003f2d0ULL
#define MCMN_PATCH_ADRP_ORIG           0xf9403660u
#define MCMN_PATCH_ADRP_NEW            0xd0000096u /* adrp x22, #0x51000 */

#define MCMN_PATCH_ADD_OFF             0x0003f2dcULL
#define MCMN_PATCH_ADD_ORIG            0xf9400016u
#define MCMN_PATCH_ADD_NEW             0x912132d6u /* add x22, x22, #0x84c ("/dev/sda") */

#define MCMN_PATCH_XFER_OFF            0x0003f464ULL
#define MCMN_PATCH_XFER_ORIG           0xd2a00040u
#define MCMN_PATCH_XFER_NEW            0xd2a00200u /* mov x0, #0x100000 (1 MB DMA) */

#define MCMN_PATCH_SPD_OFF             0x0003f474ULL
#define MCMN_PATCH_SPD_ORIG            0x52800061u
#define MCMN_PATCH_SPD_NEW             0x52805a01u /* mov w1, #0x2d0 (V90 720 Mbps) */

#define MCMN_PATCH_TYPE_OFF            0x0003f49cULL
#define MCMN_PATCH_TYPE_ORIG           0x52906000u
#define MCMN_PATCH_TYPE_NEW            0x52904040u /* mov w0, #0x8202 (SDXC) */
