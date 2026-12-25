/** @file
  FWLab benign S1 canary DXE driver.
  Emits a debugcon marker and sets one volatile BS+RT UEFI variable
  (FWLabCanary). Performs no networking, no flash mutation, no persistence
  outside the VM, and no hardware protection bypass.
**/

#include <Uefi.h>
#include <Library/DebugLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiRuntimeServicesTableLib.h>

STATIC CONST CHAR8 mCanaryPayload[] = "FWLAB_S1_CANARY_V1";

EFI_STATUS
EFIAPI
CanaryDxeEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;

  DEBUG ((
    DEBUG_INFO,
    "[FWLAB-CANARY-DXE] marker=FWLAB_S1_CANARY_ACTIVE guid=%g\n",
    &gEfiCallerIdGuid
    ));

  Status = gRT->SetVariable (
                  L"FWLabCanary",
                  &gFwLabCanaryVarGuid,
                  EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
                  sizeof (mCanaryPayload) - 1,
                  (VOID *)mCanaryPayload
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((
      DEBUG_INFO,
      "[FWLAB-CANARY-DXE] SetVariable(FWLabCanary) status=%r\n",
      Status
      ));
  }

  return EFI_SUCCESS;
}
