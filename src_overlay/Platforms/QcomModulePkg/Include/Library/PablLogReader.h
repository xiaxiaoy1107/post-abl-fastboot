/*
 * Copyright (c) 2026 PABL-FB Contributors. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-PABL-FB-NonCommercial
 *
 * Read-only viewer API for the 64 KiB MU_RING_LOG buffers
 * (Live ring in "UEFI RESV", Prev warm-reset ring in "Kernel Log" + 0x110000).
 */

#ifndef __PABL_LOG_READER_H__
#define __PABL_LOG_READER_H__

#include <Uefi.h>

typedef enum {
  PABL_LOG_SRC_LIVE = 0,
  PABL_LOG_SRC_PREV,
  PABL_LOG_SRC_MAX
} PABL_LOG_SOURCE;

typedef enum {
  PABL_LOG_LVL_INFO = 0,
  PABL_LOG_LVL_WARN,
  PABL_LOG_LVL_ERR,
  PABL_LOG_LVL_DEBUG
} PABL_LOG_LEVEL;

BOOLEAN
PablLogReaderHasPrevLog (
  VOID
  );

EFI_STATUS
PablLogReaderRefresh (
  IN  PABL_LOG_SOURCE  Source,
  OUT BOOLEAN         *OutChanged OPTIONAL
  );

UINT32
PablLogReaderGetGeneration (
  IN PABL_LOG_SOURCE Source
  );

UINT32
PablLogReaderGetTotalWritten (
  IN PABL_LOG_SOURCE Source
  );

BOOLEAN
PablLogReaderIsWrapped (
  IN PABL_LOG_SOURCE Source
  );

UINT32
PablLogReaderGetLineCount (
  IN PABL_LOG_SOURCE Source
  );

BOOLEAN
PablLogReaderGetLine (
  IN  PABL_LOG_SOURCE  Source,
  IN  UINT32           LineIndex,
  OUT CHAR8           *OutBuf,
  IN  UINTN            OutBufSize,
  OUT PABL_LOG_LEVEL  *OutLevel OPTIONAL
  );

#endif /* __PABL_LOG_READER_H__ */
