/** @file
  FWLab minimal signed UEFI loader (\EFI\BOOT\BOOTX64.EFI).
  Loads \EFI\FWLAB\VMLINUZ.EFI via BootServices->LoadImage() so OVMF
  enforces Secure Boot verification and extends TPM2 PCR4 with the signed
  kernel image, then passes the initrd and serial console command line.
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiApplicationEntryPoint.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>
#include <Protocol/LoadedImage.h>

STATIC CONST CHAR16 mKernelPath[] = L"\\EFI\\FWLAB\\VMLINUZ.EFI";
STATIC CONST CHAR16 mCmdLine[]    =
  L"initrd=\\EFI\\FWLAB\\INITRAMFS.IMG console=ttyS0,115200 rdinit=/init quiet panic=1";

EFI_STATUS
EFIAPI
UefiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS                 Status;
  EFI_LOADED_IMAGE_PROTOCOL  *SelfImage;
  EFI_LOADED_IMAGE_PROTOCOL  *KernelImage;
  EFI_DEVICE_PATH_PROTOCOL   *KernelDevPath;
  EFI_HANDLE                 KernelHandle;
  CHAR16                     *LoadOpts;
  UINTN                      LoadOptsSize;

  SelfImage     = NULL;
  KernelImage   = NULL;
  KernelDevPath = NULL;
  KernelHandle  = NULL;

  Status = gBS->HandleProtocol (
                  ImageHandle,
                  &gEfiLoadedImageProtocolGuid,
                  (VOID **)&SelfImage
                  );
  if (EFI_ERROR (Status)) {
    Print (L"[FWLAB-BOOT] HandleProtocol(Self) failed: %r\n", Status);
    return Status;
  }

  KernelDevPath = FileDevicePath (SelfImage->DeviceHandle, (CHAR16 *)mKernelPath);
  if (KernelDevPath == NULL) {
    Print (L"[FWLAB-BOOT] FileDevicePath failed\n");
    return EFI_OUT_OF_RESOURCES;
  }

  DEBUG ((DEBUG_INFO, "[FWLAB-BOOT] Loading %s\n", mKernelPath));
#ifdef FWLAB_ALT_LOADER
  DEBUG ((DEBUG_INFO, "[FWLAB-BOOT-ALT] Alternate signed loader active (S3b)\n"));
#endif
  Status = gBS->LoadImage (
                  TRUE,
                  ImageHandle,
                  KernelDevPath,
                  NULL,
                  0,
                  &KernelHandle
                  );
  FreePool (KernelDevPath);
  if (EFI_ERROR (Status)) {
    Print (L"[FWLAB-BOOT] LoadImage(%s) failed: %r\n", mKernelPath, Status);
    DEBUG ((DEBUG_INFO, "[FWLAB-BOOT] LoadImage failed: %r\n", Status));
    return Status;
  }

  Status = gBS->HandleProtocol (
                  KernelHandle,
                  &gEfiLoadedImageProtocolGuid,
                  (VOID **)&KernelImage
                  );
  if (EFI_ERROR (Status)) {
    Print (L"[FWLAB-BOOT] HandleProtocol(Kernel) failed: %r\n", Status);
    return Status;
  }

  LoadOptsSize = StrSize (mCmdLine);
  LoadOpts     = AllocateCopyPool (LoadOptsSize, mCmdLine);
  if (LoadOpts == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  KernelImage->LoadOptions     = LoadOpts;
  KernelImage->LoadOptionsSize = (UINT32)LoadOptsSize;

  DEBUG ((DEBUG_INFO, "[FWLAB-BOOT] Starting kernel\n"));
  Status = gBS->StartImage (KernelHandle, NULL, NULL);
  if (EFI_ERROR (Status)) {
    Print (L"[FWLAB-BOOT] StartImage failed: %r\n", Status);
    DEBUG ((DEBUG_INFO, "[FWLAB-BOOT] StartImage failed: %r\n", Status));
  }

  return Status;
}
