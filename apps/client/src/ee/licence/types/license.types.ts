// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
export interface ILicenseInfo {
  seatCount: number;
  seatLimitExceeded: boolean;
}

export type LicenseReminderState = {
  state: string;
  step?: number | string;
};

export type LicenseReminder = {
  license: ILicenseInfo;
  reminder: LicenseReminderState;
  dismiss: () => void;
};
