// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import { atom } from "jotai";

export type Entitlements = {
  cloud?: boolean;
  tier: string;
  features: string[];
};

export const NO_ENTITLEMENTS: Entitlements = {
  cloud: false,
  tier: "free",
  features: [],
};

export const entitlementAtom = atom<Entitlements | null>(NO_ENTITLEMENTS);
