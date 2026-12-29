/*
 * Copyright (c) 2026 PABL-FB Contributors. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-PABL-FB-NonCommercial
 *
 * Minimal UI backend: single-screen integrated device status + live MU_RING_LOG
 * viewer designed for early bring-up and zero-keypad devices.
 */

#include "AutoGen.h"
#include "FastbootVersionInfo.h"
#ifndef PABL_FB_VERSION_NAME
#define PABL_FB_VERSION_NAME "v0.0.0-dev"
#endif

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DrawUI.h>
#include <Library/FastbootMenu.h>
#include <Library/PablCanvas.h>
#include <Library/PablI18n.h>
#include <Library/PablLogReader.h>
#include <Library/PablUiBackend.h>
#include <Library/PablUiModel.h>
#include <Library/PrintLib.h>
#include <Uefi.h>

#define MINIMAL_ACTION_COUNT 4U

STATIC PABL_UI_FALLBACK_REASON mMinimalFallbackReason = PABL_UI_FALLBACK_NONE;

STATIC CONST UINT32 mMinimalActions[MINIMAL_ACTION_COUNT] = {
  RESTART,
  REBOOT_POST_ABL_FASTBOOT,
  TOGGLE_UI_PROFILE,
  POWEROFF
};

UINT32
PablUiMinimalGetActionCount (VOID)
{
  return MINIMAL_ACTION_COUNT;
}

UINT32
PablUiMinimalGetActionId (IN UINT32 Index)
{
  if (Index >= MINIMAL_ACTION_COUNT) {
    return NOACTION;
  }
  return mMinimalActions[Index];
}

VOID
PablUiMinimalSetFallbackReason (IN PABL_UI_FALLBACK_REASON Reason)
{
  mMinimalFallbackReason = Reason;
}

STATIC CONST CHAR8 *
GetMinimalActionLabel (IN UINT32 Index)
{
  switch (Index) {
  case 0U:
    return PablStr (STR_UI_MIN_BTN_START);
  case 1U:
    return PablStr (STR_UI_MIN_BTN_REBOOT);
  case 2U:
    return PablStr (STR_UI_MIN_BTN_CONSOLE);
  case 3U:
  default:
    return PablStr (STR_UI_MIN_BTN_POWEROFF);
  }
}

STATIC INT32
MeasureMinimalLogLineHeight (
  IN UINT32 LineIndex,
  IN INT32  MaxWidth,
  IN UINT32 FontPx,
  IN INT32  LineH,
  IN INT32  WrapLineGap
  )
{
  CHAR8          LineBuf[512];
  PABL_LOG_LEVEL Lvl = PABL_LOG_LVL_INFO;
  BOOLEAN        Bold;
  INT32          H;

  if (!PablLogReaderGetLine (PABL_LOG_SRC_LIVE, LineIndex, LineBuf,
                             sizeof (LineBuf), &Lvl)) {
    return LineH;
  }
  Bold = (Lvl == PABL_LOG_LVL_ERR);
  if ((INT32)PablCanvasMeasureText (LineBuf, FontPx, Bold) <= MaxWidth) {
    return LineH;
  }
  H = PablCanvasDrawTextWrapped (
      NULL, 0, 0, MaxWidth, 0,
      LineBuf, FontPx, Bold, PablRgb (0, 0, 0), WrapLineGap, TRUE);
  return (H > LineH) ? H : LineH;
}

STATIC EFI_STATUS
RenderMinimalScreen (
  IN UINT32  SelectedIndex,
  IN BOOLEAN ForceSuperRefresh
  )
{
  EFI_STATUS       Status;
  PABL_CANVAS_CTX  Ctx;
  PABL_DEVINFO_ROW Rows[PABL_MAX_DEVINFO_ROWS];
  UINT32           RowCount = 0U;
  UINT32           LineCount;
  INT32            ContentX;
  INT32            ContentW;
  INT32            TopY;
  INT32            BottomLimitY;
  INT32            AvailH;
  INT32            InfoH;
  INT32            BarH;
  INT32            BarY;
  INT32            LogY;
  INT32            LogH;
  INT32            HdrH;
  INT32            Pad = 10;
  UINT32           InfoFontPx;
  UINT32           LogFontPx;
  INT32            InfoLineH;
  INT32            LogLineH;
  BOOLEAN          HasKeypad;
  CHAR8            BadgeBuf[64];
  CHAR8            LineBuf[512];
  UINT32           i;

  PablUiCollectDeviceInfoRows (Rows, &RowCount, ForceSuperRefresh);
  PablLogReaderRefresh (PABL_LOG_SRC_LIVE, NULL);
  LineCount = PablLogReaderGetLineCount (PABL_LOG_SRC_LIVE);

  /* Full-screen viewport; FbCon is suppressed while canvas is active */
  Status = PablCanvasBeginFrame (FALSE, &Ctx);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  gPablUiDirtyState.LastRenderedThemeMode = Ctx.Theme.Mode;
  PablCanvasFillPageBackground (&Ctx);

  HasKeypad = (mMinimalFallbackReason != PABL_UI_FALLBACK_NO_KEYPAD) &&
              PablUiIsKeypadAvailable ();

  if (mMinimalFallbackReason == PABL_UI_FALLBACK_NO_KEYPAD) {
    AsciiSPrint (BadgeBuf, sizeof (BadgeBuf), "%a | %a",
                 PablStr (STR_UI_MIN_BADGE),
                 PablStr (STR_UI_MIN_NO_KEYPAD));
  } else {
    AsciiSPrint (BadgeBuf, sizeof (BadgeBuf), "%a | %a",
                 PablStr (STR_UI_MIN_BADGE),
                 PABL_FB_VERSION_NAME);
  }

  TopY = PablCanvasDrawBreedHeader (
      &Ctx,
      PablStr (STR_GUI_BC_MAIN),
      BadgeBuf,
      (mMinimalFallbackReason == PABL_UI_FALLBACK_NO_KEYPAD));

  ContentX = Ctx.MarginX;
  ContentW = (INT32)Ctx.ScreenW - (Ctx.MarginX * 2);
  BottomLimitY = (INT32)Ctx.ViewportH - Ctx.MarginY;
  AvailH = BottomLimitY - TopY;
  if (AvailH < 180) {
    AvailH = 180;
  }

  InfoFontPx = Ctx.FontSmallPx;
  if (InfoFontPx > 30U) {
    InfoFontPx = 30U;
  }
  if (InfoFontPx < 14U) {
    InfoFontPx = 14U;
  }
  InfoLineH = (INT32)PablCanvasLineHeight (InfoFontPx);

  LogFontPx = InfoFontPx;
  LogLineH = (INT32)PablCanvasLineHeight (LogFontPx);

  /* Layout split: ~38-40% upper info pane, ~7-8% action bar, ~52% live log */
  InfoH = (Ctx.ScreenW < Ctx.ScreenH)
              ? ((AvailH * 36) / 100)
              : ((AvailH * 38) / 100);
  BarH = InfoLineH + 24;
  if (BarH < 36) {
    BarH = 36;
  }
  if (BarH > (AvailH / 10)) {
    BarH = AvailH / 10;
  }
  BarY = TopY + InfoH + 8;
  LogY = BarY + BarH + 8;
  LogH = BottomLimitY - LogY;
  if (LogH < 80) {
    LogH = 80;
  }

  /* 1. Upper pane: Device Info summary */
  PablCanvasDrawBox (&Ctx, ContentX, TopY, ContentW, InfoH,
                     Ctx.Theme.CardBg, Ctx.Theme.BorderStrong, Ctx.BorderThin);
  HdrH = InfoLineH + 10;
  PablCanvasFillRect (&Ctx, ContentX + 1, TopY + 1, ContentW - 2, HdrH,
                      Ctx.Theme.TableKeyBg);
  PablCanvasDrawText (&Ctx, ContentX + Pad, TopY + 5,
                      PablStr (STR_UI_MIN_INFO_HDR),
                      InfoFontPx, TRUE, Ctx.Theme.SemanticInfo);

  {
    INT32 BodyY = TopY + HdrH + 6;
    INT32 BodyH = InfoH - HdrH - 10;
    INT32 RowGap = 4;
    INT32 RowStep = InfoLineH + RowGap;
    BOOLEAN TwoCols = (Ctx.ScreenW >= Ctx.ScreenH) && (ContentW >= 680);

    PablCanvasSetClip (&Ctx, ContentX + Pad, BodyY, ContentW - (Pad * 2), BodyH);

    if (TwoCols) {
      UINT32 Half = (RowCount + 1U) / 2U;
      INT32  ColGap = 28;
      INT32  ColW = (ContentW - (Pad * 2) - ColGap) / 2;
      INT32  KeyW = (ColW * 38) / 100;
      INT32  ColonW = (INT32)PablCanvasMeasureText (":", InfoFontPx, TRUE);
      INT32  ValXOff = KeyW + 6 + ColonW + 10;
      INT32  ValW = ColW - ValXOff;

      for (i = 0U; i < RowCount; i++) {
        UINT32 Col = (i < Half) ? 0U : 1U;
        UINT32 Row = (i < Half) ? i : (i - Half);
        INT32  Rx = ContentX + Pad + ((INT32)Col * (ColW + ColGap));
        INT32  Ry = BodyY + ((INT32)Row * RowStep);
        EFI_GRAPHICS_OUTPUT_BLT_PIXEL ValCol;

        if ((Ry + InfoLineH) > (BodyY + BodyH)) {
          continue;
        }
        ValCol = PablCanvasMapSemanticColor (&Ctx.Theme, Rows[i].LegacyColor);
        PablCanvasDrawTextEllipsis (&Ctx, Rx, Ry, KeyW, Rows[i].Key,
                                    InfoFontPx, TRUE, Ctx.Theme.TextSecondary);
        PablCanvasDrawText (&Ctx, Rx + KeyW + 6, Ry, ":",
                            InfoFontPx, TRUE, Ctx.Theme.TextMuted);
        PablCanvasDrawTextEllipsis (&Ctx, Rx + ValXOff, Ry, ValW, Rows[i].Value,
                                    InfoFontPx,
                                    (Rows[i].LegacyColor != BGR_WHITE),
                                    ValCol);
      }
    } else {
      INT32 KeyW = (ContentW * 38) / 100;
      INT32 ColonW = (INT32)PablCanvasMeasureText (":", InfoFontPx, TRUE);
      INT32 ValXOff = KeyW + 6 + ColonW + 10;
      INT32 ValW = ContentW - (Pad * 2) - ValXOff;

      for (i = 0U; i < RowCount; i++) {
        INT32 Ry = BodyY + ((INT32)i * RowStep);
        EFI_GRAPHICS_OUTPUT_BLT_PIXEL ValCol;

        if ((Ry + InfoLineH) > (BodyY + BodyH)) {
          break;
        }
        ValCol = PablCanvasMapSemanticColor (&Ctx.Theme, Rows[i].LegacyColor);
        PablCanvasDrawTextEllipsis (&Ctx, ContentX + Pad, Ry, KeyW, Rows[i].Key,
                                    InfoFontPx, TRUE, Ctx.Theme.TextSecondary);
        PablCanvasDrawText (&Ctx, ContentX + Pad + KeyW + 6, Ry, ":",
                            InfoFontPx, TRUE, Ctx.Theme.TextMuted);
        PablCanvasDrawTextEllipsis (&Ctx, ContentX + Pad + ValXOff, Ry, ValW,
                                    Rows[i].Value, InfoFontPx,
                                    (Rows[i].LegacyColor != BGR_WHITE),
                                    ValCol);
      }
    }

    PablCanvasResetClip (&Ctx);
  }

  /* 2. Middle compact action strip */
  if (HasKeypad) {
    INT32 Gap = 10;
    INT32 BtnW = (ContentW - ((INT32)(MINIMAL_ACTION_COUNT - 1U) * Gap)) /
                 (INT32)MINIMAL_ACTION_COUNT;
    if (SelectedIndex >= MINIMAL_ACTION_COUNT) {
      SelectedIndex = 0U;
    }
    for (i = 0U; i < MINIMAL_ACTION_COUNT; i++) {
      INT32 Bx = ContentX + ((INT32)i * (BtnW + Gap));
      BOOLEAN IsDanger = (i == 3U);
      PablCanvasDrawBreedButton (&Ctx, Bx, BarY, BtnW, BarH,
                                 GetMinimalActionLabel (i),
                                 (i == SelectedIndex),
                                 IsDanger, FALSE);
    }
  } else {
    PablCanvasDrawBox (&Ctx, ContentX, BarY, ContentW, BarH,
                       Ctx.Theme.AlertWarnBg, Ctx.Theme.AlertWarnBorder,
                       Ctx.BorderThin);
    PablCanvasDrawTextCentered (&Ctx, ContentX, BarY, ContentW, BarH,
                                PablStr (STR_UI_MIN_NO_KEYPAD_HINT),
                                InfoFontPx, TRUE, Ctx.Theme.SemanticWarn);
  }

  /* 3. Lower pane: live auto-tailing MU_RING_LOG viewer */
  PablCanvasDrawBox (&Ctx, ContentX, LogY, ContentW, LogH,
                     Ctx.Theme.CardBg, Ctx.Theme.BorderStrong, Ctx.BorderThin);
  PablCanvasFillRect (&Ctx, ContentX + 1, LogY + 1, ContentW - 2, HdrH,
                      Ctx.Theme.TableKeyBg);
  PablCanvasDrawText (&Ctx, ContentX + Pad, LogY + 5,
                      PablStr (STR_UI_MIN_LOG_HDR),
                      InfoFontPx, TRUE, Ctx.Theme.SemanticInfo);

  {
    CHAR8 LogStat[48];
    INT32 StatW;
    AsciiSPrint (LogStat, sizeof (LogStat), "%u lines | %a",
                 LineCount, PablStr (STR_GUI_LOGS_TAIL));
    StatW = (INT32)PablCanvasMeasureText (LogStat, InfoFontPx, FALSE);
    PablCanvasDrawText (&Ctx, ContentX + ContentW - Pad - StatW, LogY + 5,
                        LogStat, InfoFontPx, FALSE, Ctx.Theme.TextSecondary);
  }

  {
    INT32  BodyY = LogY + HdrH + 6;
    INT32  BodyH = LogH - HdrH - 10;
    INT32  LogTextW = ContentW - (Pad * 2);
    INT32  EntryGap = 3;
    INT32  WrapLineGap = 1;
    UINT32 StartLine = 0U;
    INT32  CurY;
    INT32  MaxY;

    if (BodyH < LogLineH) {
      BodyH = LogLineH;
    }
    PablCanvasSetClip (&Ctx, ContentX + Pad, BodyY, LogTextW, BodyH);

    if (LineCount == 0U) {
      PablCanvasDrawTextCentered (&Ctx, ContentX, BodyY, ContentW, BodyH,
                                  PablStr (STR_GUI_LOGS_EMPTY),
                                  InfoFontPx, FALSE, Ctx.Theme.TextMuted);
    } else {
      INT32  UsedH = 0;
      UINT32 BackIdx = LineCount;

      StartLine = LineCount - 1U;
      while (BackIdx > 0U) {
        INT32 H;
        INT32 Needed;
        BackIdx--;
        H = MeasureMinimalLogLineHeight (BackIdx, LogTextW, LogFontPx,
                                         LogLineH, WrapLineGap);
        Needed = (UsedH == 0) ? H : (EntryGap + H);
        if ((UsedH > 0) && ((UsedH + Needed) > BodyH)) {
          break;
        }
        UsedH += Needed;
        StartLine = BackIdx;
        if (UsedH >= BodyH) {
          break;
        }
      }

      CurY = BodyY;
      MaxY = BodyY + BodyH;
      for (i = StartLine; i < LineCount; i++) {
        PABL_LOG_LEVEL                Lvl = PABL_LOG_LVL_INFO;
        EFI_GRAPHICS_OUTPUT_BLT_PIXEL Col = Ctx.Theme.TextPrimary;
        BOOLEAN                       Bold = FALSE;
        INT32                         RemH = MaxY - CurY;
        INT32                         DrawnH;

        if (RemH < LogLineH) {
          break;
        }
        if (!PablLogReaderGetLine (PABL_LOG_SRC_LIVE, i, LineBuf,
                                   sizeof (LineBuf), &Lvl)) {
          continue;
        }
        if (Lvl == PABL_LOG_LVL_ERR) {
          Col = Ctx.Theme.SemanticErr;
          Bold = TRUE;
        } else if (Lvl == PABL_LOG_LVL_WARN) {
          Col = Ctx.Theme.SemanticWarn;
        } else if (Lvl == PABL_LOG_LVL_DEBUG) {
          Col = Ctx.Theme.TextMuted;
        }

        DrawnH = PablCanvasDrawTextWrapped (
            &Ctx, ContentX + Pad, CurY, LogTextW, RemH,
            LineBuf, LogFontPx, Bold, Col, WrapLineGap, FALSE);
        if (DrawnH < LogLineH) {
          DrawnH = LogLineH;
        }
        CurY += DrawnH + EntryGap;
      }
    }

    PablCanvasResetClip (&Ctx);
  }

  return PablCanvasEndFrame (&Ctx);
}

STATIC EFI_STATUS
MinimalInit (VOID)
{
  return PablCanvasEnsureReady ();
}

STATIC VOID
MinimalDeinit (VOID)
{
}

STATIC EFI_STATUS
MinimalRenderPage (
  IN CONST FASTBOOT_MENU_PAGE *Page,
  IN UINT32                    SelectedIndex,
  IN BOOLEAN                   ForceSuperRefresh
  )
{
  (VOID)Page;
  return RenderMinimalScreen (SelectedIndex, ForceSuperRefresh);
}

STATIC EFI_STATUS
MinimalOnFocusChange (
  IN CONST FASTBOOT_MENU_PAGE *Page,
  IN UINT32                    NewIndex
  )
{
  (VOID)Page;
  return RenderMinimalScreen (NewIndex, FALSE);
}

STATIC EFI_STATUS
MinimalOnLogScroll (
  IN INT32   DeltaLines,
  IN BOOLEAN ToTail
  )
{
  (VOID)DeltaLines;
  (VOID)ToTail;
  return RenderMinimalScreen (0U, FALSE);
}

STATIC EFI_STATUS
MinimalOnDataDirty (
  IN CONST FASTBOOT_MENU_PAGE *Page,
  IN UINT32                    SelectedIndex
  )
{
  (VOID)Page;
  return RenderMinimalScreen (SelectedIndex, FALSE);
}

STATIC VOID
MinimalTick (IN UINT64 NowMs)
{
  (VOID)NowMs;
  /* Reserved for Phase 3 animations & live log tailing enhancements */
}

CONST PABL_UI_BACKEND gPablUiBackendMinimal = {
  .ProfileId           = PABL_UI_PROFILE_MINIMAL,
  .Name                = "minimal",
  .SuppressFbConInMenu = TRUE,
  .SupportsAnimation   = FALSE,
  .Init                = MinimalInit,
  .Deinit              = MinimalDeinit,
  .RenderPage          = MinimalRenderPage,
  .OnFocusChange       = MinimalOnFocusChange,
  .OnLogScroll         = MinimalOnLogScroll,
  .OnDataDirty         = MinimalOnDataDirty,
  .Tick                = MinimalTick,
};
