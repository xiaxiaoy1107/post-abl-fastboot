/*
 * Copyright (c) 2026 PABL-FB Contributors. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-PABL-FB-NonCommercial
 *
 * UI-agnostic data model, device info collection, page definitions,
 * keypad probing, and UI profile resolution.
 */

#ifndef __PABL_UI_MODEL_H__
#define __PABL_UI_MODEL_H__

#include <Uefi.h>
#include <Library/DrawUI.h>
#include <Library/FastbootMenu.h>
#include <Library/PablCanvas.h>

#define PABL_MAX_PAGE_TILES    10U
#define PABL_MAX_DEVINFO_ROWS  18U

typedef enum {
  PABL_ACCENT_INFO = 0,
  PABL_ACCENT_START,
  PABL_ACCENT_WARN,
  PABL_ACCENT_DANGER,
  PABL_ACCENT_MUTED
} PABL_TILE_ACCENT;

typedef struct {
  CHAR8            Title[64];
  CHAR8            Badge[48];
  CHAR8            Desc[256];
  PABL_TILE_ICON   Icon;
  PABL_TILE_ACCENT Accent;
  UINT32           Action;
  BOOLEAN          IsStub;
} PABL_UI_ITEM;

/* Backward-compatible alias used by Console Metro renderer */
typedef PABL_UI_ITEM PABL_METRO_TILE;

typedef struct {
  CHAR8  Key[64];
  CHAR8  Value[256];
  UINT32 LegacyColor;
} PABL_DEVINFO_ROW;

typedef struct {
  FASTBOOT_MENU_PAGE_ID PageId;
  FASTBOOT_MENU_PAGE_ID ParentPageId;
  MENU_MSG_INFO        *Options;
  PABL_UI_ITEM         *Tiles;
  UINT32                OptionCount;
  UINT32                SavedIndex;
} FASTBOOT_MENU_PAGE;

typedef enum {
  PABL_UI_FALLBACK_NONE = 0,
  PABL_UI_FALLBACK_NO_KEYPAD,
  PABL_UI_FALLBACK_NO_CANVAS,
  PABL_UI_FALLBACK_UNSUPPORTED
} PABL_UI_FALLBACK_REASON;

typedef struct {
  CHAR8           LastBatteryRawMsg[MAX_MSG_SIZE];
  UINT32          LastBatteryFgColor;
  BOOLEAN         LastBatteryLowWarn;
  UINT64          LastBatteryRefreshMs;
  BOOLEAN         BatteryRefreshInitialized;
  CHAR8           LastLateNightRawMsg[MAX_MSG_SIZE];
  BOOLEAN         LastLateNightShown;
  PABL_THEME_MODE LastRenderedThemeMode;
} PABL_UI_DIRTY_STATE;

VOID
PablUiFormatBatteryInfo (
  OUT CHAR8   *Msg,
  IN  UINTN    MsgSize,
  OUT UINT32  *FgColor,
  OUT BOOLEAN *OutIsLowWarn OPTIONAL
  );

BOOLEAN
PablUiFormatLateNightTip (
  OUT CHAR8 *Msg,
  IN  UINTN  MsgSize
  );

VOID
PablUiFormatTrailingBootInfo (
  OUT CHAR8  *Msg,
  IN  UINTN   MsgSize,
  OUT UINT32 *FgColor
  );

VOID
PablUiFormatSuperInfo (
  OUT CHAR8  *Msg,
  IN  UINTN   MsgSize,
  OUT UINT32 *FgColor,
  IN  BOOLEAN ForceRefresh
  );

VOID
PablUiCollectDeviceInfoRows (
  OUT PABL_DEVINFO_ROW *Rows,
  OUT UINT32           *OutCount,
  IN  BOOLEAN           ForceSuperRefresh
  );

BOOLEAN
PablUiCheckDynamicStateDirty (
  IN OUT PABL_UI_DIRTY_STATE *State,
  IN     UINT64               NowMs,
  IN     UINT64               IntervalMs
  );

VOID
PablUiUpdateBatteryCache (
  IN OUT PABL_UI_DIRTY_STATE *State,
  IN     CONST CHAR8         *RawMsg,
  IN     UINT32               FgColor,
  IN     BOOLEAN              IsLowWarn,
  IN     UINT64               NowMs
  );

CONST CHAR8 *
PablUiGetBreadcrumbForPage (
  IN FASTBOOT_MENU_PAGE_ID PageId
  );

VOID
PablUiInitMainPage (
  IN OUT FASTBOOT_MENU_PAGE *Page
  );

VOID
PablUiInitRebootPage (
  IN OUT FASTBOOT_MENU_PAGE *Page
  );

VOID
PablUiInitRpmbPage (
  IN OUT FASTBOOT_MENU_PAGE *Page
  );

VOID
PablUiInitDevInfoPage (
  IN OUT FASTBOOT_MENU_PAGE *Page
  );

VOID
PablUiInitLogsPage (
  IN OUT FASTBOOT_MENU_PAGE *Page
  );

VOID
PablUiInitSettingsPage (
  IN OUT FASTBOOT_MENU_PAGE *Page
  );

VOID
PablUiInitDeclinedPage (
  IN OUT FASTBOOT_MENU_PAGE *Page
  );

VOID
PablUiInitAllPages (
  IN OUT FASTBOOT_MENU_PAGE Pages[FASTBOOT_MENU_PAGE_MAX]
  );

BOOLEAN
PablUiIsKeypadAvailable (
  VOID
  );

UINT8
PablUiResolveActiveProfile (
  OUT PABL_UI_FALLBACK_REASON *OutReason OPTIONAL
  );

#endif /* __PABL_UI_MODEL_H__ */
