[PcdsFixedAtBuild.common]
  gArmTokenSpaceGuid.PcdSystemMemorySize|0x400000000        # 16GB physical RAM (SM8550_16+512)

  # Redmi K60 Pro (socrates) 1440x3200 LTPO Single-DSI CMD OLED (Panel_M2_38_0c_0a)
  gAndromedaPkgTokenSpaceGuid.PcdMipiFrameBufferWidth|1440
  gAndromedaPkgTokenSpaceGuid.PcdMipiFrameBufferHeight|3200

  # Display Caller
  gAndromedaPkgTokenSpaceGuid.PcdDisplayCallerExitDisableDisplay|FALSE
  gAndromedaPkgTokenSpaceGuid.PcdDisplayCallerStallBeforeEnable|1000

  # SM8550 QcomWDogDxe uses Gunyah (0x86000005..08)
  gAndromedaPkgTokenSpaceGuid.PcdBootHwWdogGuard|TRUE

  # Keep silent boot in production (disable PrePi/DXE verbose screen trace)
  gAndromedaPkgTokenSpaceGuid.PcdPablEarlyVerboseScreenLog|FALSE

  # Redmi K60 Pro (HyperOS 3 / Android 16) NO_AVB
  gQcomTokenSpaceGuid.PcdPablNoAvbSupported|TRUE
  gQcomTokenSpaceGuid.PcdPablTopSafeAreaPx|120
  gQcomTokenSpaceGuid.PcdPablSuperRequiredPartitions|"odm,product,system,system_ext,vendor,vendor_dlkm"

  # SMBIOS Info (Redmi K60 Pro / socrates)
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosSystemBrand|"Xiaomi"
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosSystemRetailSku|"22127RK46C"
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosSystemRetailModel|"Redmi K60 Pro"
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosSystemModel|"Redmi K60 Pro"
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosBoardModel|"socrates"
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosProcessorModel|"Snapdragon (TM) 8 Gen 2"
  gAndromedaPkgTokenSpaceGuid.PcdSmbiosProcessorRetailModel|"SM8550"

  gAndromedaPkgTokenSpaceGuid.PcdABLProduct|"socrates"

[PcdsDynamicDefault.common]
  gEfiMdeModulePkgTokenSpaceGuid.PcdVideoHorizontalResolution|1440
  gEfiMdeModulePkgTokenSpaceGuid.PcdVideoVerticalResolution|3200
  gEfiMdeModulePkgTokenSpaceGuid.PcdSetupVideoHorizontalResolution|1440
  gEfiMdeModulePkgTokenSpaceGuid.PcdSetupVideoVerticalResolution|3200
  gEfiMdeModulePkgTokenSpaceGuid.PcdSetupConOutColumn|180  # 1440 / 8
  gEfiMdeModulePkgTokenSpaceGuid.PcdSetupConOutRow|168     # 3200 / 19
  gEfiMdeModulePkgTokenSpaceGuid.PcdConOutColumn|180       # 1440 / 8
  gEfiMdeModulePkgTokenSpaceGuid.PcdConOutRow|168          # 3200 / 19
