[PcdsFixedAtBuild.common]
  gArmTokenSpaceGuid.PcdSystemMemorySize|0x300000000        # 12GB baseline (RamPartitionDxe probes full RAM)

  # Xiaomi Pad 8 Pro (P81 / piano) 3200x2136 144Hz LCD (dual-DSI DSC video mode)
  gAndromedaPkgTokenSpaceGuid.PcdMipiFrameBufferWidth|3200
  gAndromedaPkgTokenSpaceGuid.PcdMipiFrameBufferHeight|2136

  # SMBIOS Info (Xiaomi Pad 8 Pro / piano)
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosSystemBrand|"Xiaomi"
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosSystemRetailSku|"25091RP04C"
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosSystemRetailModel|"Xiaomi Pad 8 Pro"
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosSystemModel|"Xiaomi Pad 8 Pro"
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosBoardModel|"piano"

  gAndromedaPkgTokenSpaceGuid.PcdABLProduct|"piano"
  gAndromedaPkgTokenSpaceGuid.PcdBootHwWdogGuard|TRUE
  gQcomTokenSpaceGuid.PcdOemReportWifiOnlyNoImei|TRUE

[PcdsDynamicDefault.common]
  gEfiMdeModulePkgTokenSpaceGuid.PcdVideoHorizontalResolution|3200
  gEfiMdeModulePkgTokenSpaceGuid.PcdVideoVerticalResolution|2136
  gEfiMdeModulePkgTokenSpaceGuid.PcdSetupVideoHorizontalResolution|3200
  gEfiMdeModulePkgTokenSpaceGuid.PcdSetupVideoVerticalResolution|2136
  gEfiMdeModulePkgTokenSpaceGuid.PcdSetupConOutColumn|400  # 3200 / 8
  gEfiMdeModulePkgTokenSpaceGuid.PcdSetupConOutRow|112     # 2136 / 19
  gEfiMdeModulePkgTokenSpaceGuid.PcdConOutColumn|400       # 3200 / 8
  gEfiMdeModulePkgTokenSpaceGuid.PcdConOutRow|112          # 2136 / 19
