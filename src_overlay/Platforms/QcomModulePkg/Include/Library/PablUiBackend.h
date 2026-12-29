/*
 * Copyright (c) 2026 PABL-FB Contributors. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-PABL-FB-NonCommercial
 *
 * UI backend VTable abstraction supporting Minimal, Console, and future Phase 3 Fancy.
 */

#ifndef __PABL_UI_BACKEND_H__
#define __PABL_UI_BACKEND_H__

#include <Uefi.h>
#include <Library/PablUiModel.h>
#include <Library/PablLogReader.h>

typedef struct {
  UINT8        ProfileId;
  CONST CHAR8 *Name;
  BOOLEAN      SuppressFbConInMenu;
  BOOLEAN      SupportsAnimation;

  EFI_STATUS (*Init)          (VOID);
  VOID       (*Deinit)        (VOID);
  EFI_STATUS (*RenderPage)    (IN CONST FASTBOOT_MENU_PAGE *Page,
                               IN UINT32                    SelectedIndex,
                               IN BOOLEAN                   ForceSuperRefresh);
  EFI_STATUS (*OnFocusChange) (IN CONST FASTBOOT_MENU_PAGE *Page,
                               IN UINT32                    NewIndex);
  EFI_STATUS (*OnLogScroll)   (IN INT32                     DeltaLines,
                               IN BOOLEAN                   ToTail);
  EFI_STATUS (*OnDataDirty)   (IN CONST FASTBOOT_MENU_PAGE *Page,
                               IN UINT32                    SelectedIndex);
  VOID       (*Tick)          (IN UINT64                    NowMs);
} PABL_UI_BACKEND;

extern CONST PABL_UI_BACKEND gPablUiBackendConsole;
extern CONST PABL_UI_BACKEND gPablUiBackendMinimal;

/* Shared helper for Console logs state */
BOOLEAN PablUiConsoleIsLogTailMode (VOID);
PABL_LOG_SOURCE PablUiConsoleGetLogSource (VOID);
VOID PablUiConsoleSetLogSource (IN PABL_LOG_SOURCE Source);
VOID PablUiConsoleResetLogScroll (VOID);

/* Shared helper for Minimal action focus */
UINT32 PablUiMinimalGetActionCount (VOID);
UINT32 PablUiMinimalGetActionId (IN UINT32 Index);
VOID PablUiMinimalSetFallbackReason (IN PABL_UI_FALLBACK_REASON Reason);

/* Shared dirty state owned by UI layer */
extern PABL_UI_DIRTY_STATE gPablUiDirtyState;

#endif /* __PABL_UI_BACKEND_H__ */
