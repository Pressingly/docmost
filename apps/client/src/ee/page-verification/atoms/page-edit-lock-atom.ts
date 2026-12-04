// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import { atom } from "jotai";

const NO_UNLOCKED_PAGE: string | null = null;

export const unlockedVerifiedPageIdAtom = atom<string | null>(NO_UNLOCKED_PAGE);
