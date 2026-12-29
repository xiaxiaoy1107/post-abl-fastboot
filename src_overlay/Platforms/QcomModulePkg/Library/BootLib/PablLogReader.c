/*
 * Copyright (c) 2026 PABL-FB Contributors. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-PABL-FB-NonCommercial
 *
 * Read-only ring log reader for MU_RING_LOG (Live & Prev warm-reset rings).
 */

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/MemoryMapHelperLib.h>
#include <Library/PablLogReader.h>
#include <Uefi.h>

#define PABL_MU_RING_LOG_MAGIC       0x474C554DU /* 'MULG' */
#define PABL_MU_PREV_RING_LOG_MAGIC  0x474F4C50U /* 'PLOG' */
#define PABL_MU_RING_LOG_CAPACITY    0xFFF0U
#define PABL_MU_PREV_RING_OFFSET     0x00110000U
#define PABL_MU_RING_REGION_MIN      0x10000U
#define PABL_MU_KERNEL_LOG_MIN       0x120000U
#define PABL_LOG_MAX_LINES           2048U

typedef struct {
  UINT32 Magic;
  UINT32 WriteIdx;
  UINT32 TotalWritten;
  UINT32 Capacity;
  UINT8  Data[PABL_MU_RING_LOG_CAPACITY];
} PABL_MU_RING_LOG;

typedef struct {
  UINT32 Offset;
  UINT16 Length;
  UINT8  Level;
  UINT8  Reserved;
} PABL_LOG_LINE_REF;

typedef struct {
  BOOLEAN           Valid;
  BOOLEAN           Wrapped;
  UINT32            LastMagic;
  UINT32            LastTotalWritten;
  UINT32            LastWriteIdx;
  UINT32            Generation;
  UINT32            DataLen;
  UINT32            LineCount;
  UINT8             Data[PABL_MU_RING_LOG_CAPACITY];
  PABL_LOG_LINE_REF Lines[PABL_LOG_MAX_LINES];
} PABL_LOG_CACHE;

STATIC PABL_LOG_CACHE mLogCache[PABL_LOG_SRC_MAX];
STATIC BOOLEAN        mRegionsProbed = FALSE;
STATIC volatile PABL_MU_RING_LOG *mLiveRing = NULL;
STATIC volatile PABL_MU_RING_LOG *mPrevRing = NULL;

STATIC VOID
ProbeRingRegions (VOID)
{
  ARM_MEMORY_REGION_DESCRIPTOR_EX ResvRegion;
  ARM_MEMORY_REGION_DESCRIPTOR_EX KernelLogRegion;

  if (mRegionsProbed) {
    return;
  }
  mRegionsProbed = TRUE;

  ZeroMem (&ResvRegion, sizeof (ResvRegion));
  if (!EFI_ERROR (LocateMemoryMapAreaByName ("UEFI RESV", &ResvRegion)) &&
      (ResvRegion.Address != 0) &&
      (ResvRegion.Length >= PABL_MU_RING_REGION_MIN)) {
    mLiveRing = (volatile PABL_MU_RING_LOG *)(UINTN)ResvRegion.Address;
  }

  ZeroMem (&KernelLogRegion, sizeof (KernelLogRegion));
  if (!EFI_ERROR (LocateMemoryMapAreaByName ("Kernel Log", &KernelLogRegion)) &&
      (KernelLogRegion.Address != 0) &&
      (KernelLogRegion.Length >= PABL_MU_KERNEL_LOG_MIN)) {
    mPrevRing = (volatile PABL_MU_RING_LOG *)(UINTN)(KernelLogRegion.Address +
                                                      PABL_MU_PREV_RING_OFFSET);
  }
}

STATIC CHAR8
AsciiToUpper (IN CHAR8 Ch)
{
  if ((Ch >= 'a') && (Ch <= 'z')) {
    return (CHAR8)(Ch - ('a' - 'A'));
  }
  return Ch;
}

STATIC BOOLEAN
LineContainsNoCase (
  IN CONST UINT8 *Buf,
  IN UINT32       Len,
  IN CONST CHAR8 *Needle
  )
{
  UINT32 NeedleLen = 0U;
  UINT32 i;
  UINT32 j;

  if ((Buf == NULL) || (Needle == NULL) || (Needle[0] == '\0')) {
    return FALSE;
  }
  while (Needle[NeedleLen] != '\0') {
    NeedleLen++;
  }
  if (NeedleLen > Len) {
    return FALSE;
  }

  for (i = 0U; (i + NeedleLen) <= Len; i++) {
    BOOLEAN Match = TRUE;
    for (j = 0U; j < NeedleLen; j++) {
      if (AsciiToUpper ((CHAR8)Buf[i + j]) != AsciiToUpper (Needle[j])) {
        Match = FALSE;
        break;
      }
    }
    if (Match) {
      return TRUE;
    }
  }
  return FALSE;
}

STATIC PABL_LOG_LEVEL
ClassifyLogLine (
  IN CONST UINT8 *Buf,
  IN UINT32       Len
  )
{
  if ((Buf == NULL) || (Len == 0U)) {
    return PABL_LOG_LVL_INFO;
  }

  if (LineContainsNoCase (Buf, Len, "ERROR") ||
      LineContainsNoCase (Buf, Len, "ERR:") ||
      LineContainsNoCase (Buf, Len, "ASSERT") ||
      LineContainsNoCase (Buf, Len, "FATAL") ||
      LineContainsNoCase (Buf, Len, "PANIC") ||
      LineContainsNoCase (Buf, Len, "FAILED") ||
      LineContainsNoCase (Buf, Len, "FAIL:")) {
    return PABL_LOG_LVL_ERR;
  }

  if (LineContainsNoCase (Buf, Len, "WARN") ||
      LineContainsNoCase (Buf, Len, "TIMEOUT") ||
      LineContainsNoCase (Buf, Len, "MISMATCH") ||
      LineContainsNoCase (Buf, Len, "RETRY")) {
    return PABL_LOG_LVL_WARN;
  }

  if (LineContainsNoCase (Buf, Len, "VERBOSE") ||
      ((Len >= 3U) && (Buf[0] == '[') && (AsciiToUpper ((CHAR8)Buf[1]) == 'V') && (Buf[2] == ']'))) {
    return PABL_LOG_LVL_DEBUG;
  }

  return PABL_LOG_LVL_INFO;
}

STATIC VOID
AppendLineRef (
  IN OUT PABL_LOG_CACHE *Cache,
  IN     UINT32          StartOff,
  IN     UINT32          Len
  )
{
  UINT16 ClampedLen;
  UINT32 Slot;

  if ((Cache == NULL) || (Len == 0U)) {
    return;
  }
  if (Len > 65535U) {
    ClampedLen = 65535U;
  } else {
    ClampedLen = (UINT16)Len;
  }

  if (Cache->LineCount >= PABL_LOG_MAX_LINES) {
    CopyMem (&Cache->Lines[0], &Cache->Lines[1],
             sizeof (PABL_LOG_LINE_REF) * (PABL_LOG_MAX_LINES - 1U));
    Slot = PABL_LOG_MAX_LINES - 1U;
  } else {
    Slot = Cache->LineCount++;
  }

  Cache->Lines[Slot].Offset = StartOff;
  Cache->Lines[Slot].Length = ClampedLen;
  Cache->Lines[Slot].Level = (UINT8)ClassifyLogLine (&Cache->Data[StartOff], ClampedLen);
  Cache->Lines[Slot].Reserved = 0U;
}

STATIC VOID
RebuildLineIndex (IN OUT PABL_LOG_CACHE *Cache)
{
  UINT32 ReadPos = 0U;
  UINT32 WritePos = 0U;
  UINT32 LineStart = 0U;

  Cache->LineCount = 0U;
  while (ReadPos < Cache->DataLen) {
    UINT8 Ch = Cache->Data[ReadPos++];
    if ((Ch == '\r') || (Ch == '\f') || (Ch == '\v')) {
      continue;
    }
    if (Ch == '\n') {
      if (WritePos > LineStart) {
        AppendLineRef (Cache, LineStart, WritePos - LineStart);
      }
      LineStart = WritePos;
      continue;
    }
    if ((Ch < 0x20U) || (Ch > 0x7EU)) {
      Ch = (Ch == '\t') ? ' ' : '.';
    }
    Cache->Data[WritePos++] = Ch;
  }

  if (WritePos > LineStart) {
    AppendLineRef (Cache, LineStart, WritePos - LineStart);
  }
  Cache->DataLen = WritePos;
}

STATIC volatile PABL_MU_RING_LOG *
GetRingForSource (
  IN  PABL_LOG_SOURCE  Source,
  OUT UINT32          *OutExpectedMagic
  )
{
  ProbeRingRegions ();
  if (Source == PABL_LOG_SRC_LIVE) {
    if (OutExpectedMagic != NULL) {
      *OutExpectedMagic = PABL_MU_RING_LOG_MAGIC;
    }
    return mLiveRing;
  }
  if (Source == PABL_LOG_SRC_PREV) {
    if (OutExpectedMagic != NULL) {
      *OutExpectedMagic = PABL_MU_PREV_RING_LOG_MAGIC;
    }
    return mPrevRing;
  }
  return NULL;
}

BOOLEAN
PablLogReaderHasPrevLog (VOID)
{
  UINT32 ExpectedMagic = 0U;
  volatile PABL_MU_RING_LOG *Ring = GetRingForSource (PABL_LOG_SRC_PREV, &ExpectedMagic);

  if (Ring == NULL) {
    return FALSE;
  }
  InvalidateDataCacheRange ((VOID *)(UINTN)Ring, PABL_MU_RING_REGION_MIN);
  return ((Ring->Magic == ExpectedMagic) &&
          (Ring->Capacity == PABL_MU_RING_LOG_CAPACITY) &&
          (Ring->WriteIdx < PABL_MU_RING_LOG_CAPACITY) &&
          (Ring->TotalWritten > 0U));
}

EFI_STATUS
PablLogReaderRefresh (
  IN  PABL_LOG_SOURCE  Source,
  OUT BOOLEAN         *OutChanged OPTIONAL
  )
{
  UINT32                     ExpectedMagic = 0U;
  volatile PABL_MU_RING_LOG *Ring;
  PABL_LOG_CACHE            *Cache;
  UINT32                     Magic;
  UINT32                     WriteIdx;
  UINT32                     TotalWritten;
  UINT32                     Capacity;

  if (OutChanged != NULL) {
    *OutChanged = FALSE;
  }
  if (Source >= PABL_LOG_SRC_MAX) {
    return EFI_INVALID_PARAMETER;
  }

  Cache = &mLogCache[Source];
  Ring = GetRingForSource (Source, &ExpectedMagic);
  if (Ring == NULL) {
    if (Cache->Valid) {
      ZeroMem (Cache, sizeof (*Cache));
      Cache->Generation++;
      if (OutChanged != NULL) {
        *OutChanged = TRUE;
      }
    }
    return EFI_NOT_FOUND;
  }

  InvalidateDataCacheRange ((VOID *)(UINTN)Ring, PABL_MU_RING_REGION_MIN);
  Magic = Ring->Magic;
  WriteIdx = Ring->WriteIdx;
  TotalWritten = Ring->TotalWritten;
  Capacity = Ring->Capacity;

  if ((Magic != ExpectedMagic) ||
      (Capacity != PABL_MU_RING_LOG_CAPACITY) ||
      (WriteIdx >= PABL_MU_RING_LOG_CAPACITY)) {
    if (Cache->Valid) {
      ZeroMem (Cache, sizeof (*Cache));
      Cache->Generation++;
      if (OutChanged != NULL) {
        *OutChanged = TRUE;
      }
    }
    return EFI_NOT_FOUND;
  }

  if (Cache->Valid &&
      (Cache->LastMagic == Magic) &&
      (Cache->LastTotalWritten == TotalWritten) &&
      (Cache->LastWriteIdx == WriteIdx)) {
    return EFI_SUCCESS;
  }

  if (TotalWritten <= PABL_MU_RING_LOG_CAPACITY) {
    Cache->DataLen = TotalWritten;
    Cache->Wrapped = FALSE;
    CopyMem (Cache->Data, (CONST VOID *)(UINTN)Ring->Data, Cache->DataLen);
  } else {
    UINT32 TailLen = PABL_MU_RING_LOG_CAPACITY - WriteIdx;
    Cache->Wrapped = TRUE;
    CopyMem (Cache->Data, (CONST VOID *)(UINTN)&Ring->Data[WriteIdx], TailLen);
    if (WriteIdx > 0U) {
      CopyMem (&Cache->Data[TailLen], (CONST VOID *)(UINTN)Ring->Data, WriteIdx);
    }
    Cache->DataLen = PABL_MU_RING_LOG_CAPACITY;
  }

  RebuildLineIndex (Cache);
  Cache->Valid = TRUE;
  Cache->LastMagic = Magic;
  Cache->LastTotalWritten = TotalWritten;
  Cache->LastWriteIdx = WriteIdx;
  Cache->Generation++;

  if (OutChanged != NULL) {
    *OutChanged = TRUE;
  }
  return EFI_SUCCESS;
}

UINT32
PablLogReaderGetGeneration (IN PABL_LOG_SOURCE Source)
{
  if (Source >= PABL_LOG_SRC_MAX) {
    return 0U;
  }
  return mLogCache[Source].Generation;
}

UINT32
PablLogReaderGetTotalWritten (IN PABL_LOG_SOURCE Source)
{
  if (Source >= PABL_LOG_SRC_MAX) {
    return 0U;
  }
  return mLogCache[Source].LastTotalWritten;
}

BOOLEAN
PablLogReaderIsWrapped (IN PABL_LOG_SOURCE Source)
{
  if (Source >= PABL_LOG_SRC_MAX) {
    return FALSE;
  }
  return mLogCache[Source].Wrapped;
}

UINT32
PablLogReaderGetLineCount (IN PABL_LOG_SOURCE Source)
{
  if (Source >= PABL_LOG_SRC_MAX) {
    return 0U;
  }
  return mLogCache[Source].LineCount;
}

BOOLEAN
PablLogReaderGetLine (
  IN  PABL_LOG_SOURCE  Source,
  IN  UINT32           LineIndex,
  OUT CHAR8           *OutBuf,
  IN  UINTN            OutBufSize,
  OUT PABL_LOG_LEVEL  *OutLevel OPTIONAL
  )
{
  CONST PABL_LOG_CACHE    *Cache;
  CONST PABL_LOG_LINE_REF *Ref;
  UINTN                    CopyLen;

  if ((OutBuf == NULL) || (OutBufSize == 0U)) {
    return FALSE;
  }
  OutBuf[0] = '\0';
  if (OutLevel != NULL) {
    *OutLevel = PABL_LOG_LVL_INFO;
  }
  if (Source >= PABL_LOG_SRC_MAX) {
    return FALSE;
  }

  Cache = &mLogCache[Source];
  if (!Cache->Valid || (LineIndex >= Cache->LineCount)) {
    return FALSE;
  }

  Ref = &Cache->Lines[LineIndex];
  CopyLen = Ref->Length;
  if (CopyLen >= OutBufSize) {
    CopyLen = OutBufSize - 1U;
  }
  CopyMem (OutBuf, &Cache->Data[Ref->Offset], CopyLen);
  OutBuf[CopyLen] = '\0';

  if (OutLevel != NULL) {
    *OutLevel = (PABL_LOG_LEVEL)Ref->Level;
  }
  return TRUE;
}
