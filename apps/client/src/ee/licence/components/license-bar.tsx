// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type {
  ILicenseInfo,
  LicenseReminderState,
} from "@/ee/licence/types/license.types.ts";

export type LicenseBarProps = {
  license: ILicenseInfo;
  reminder: LicenseReminderState;
  onDismiss: () => void;
};

export function LicenseBar(_props: LicenseBarProps): null {
  return null;
}
