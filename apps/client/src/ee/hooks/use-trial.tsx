// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
export type TrialState = {
  isTrial: boolean;
  trialDaysLeft: number;
};

const NO_TRIAL: TrialState = { isTrial: false, trialDaysLeft: 0 };

export default function useTrial(): TrialState {
  return NO_TRIAL;
}
