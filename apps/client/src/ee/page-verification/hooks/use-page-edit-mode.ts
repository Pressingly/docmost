// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import { useAtom } from "jotai";
import { currentPageEditModeAtom } from "@/features/editor/atoms/editor-atoms.ts";
import type { PageEditMode } from "@/features/user/types/user.types.ts";
import { noop } from "@/ee/stub-utils.ts";

export type PageEditModeState = {
  editMode: PageEditMode;
  changeEditMode: (mode: PageEditMode) => void;
  isCheckingLock: boolean;
  isLocked: boolean;
  verificationUnavailable: boolean;
  retryingVerification: boolean;
  retryVerification: () => void;
};

const alwaysAllowSync = (): boolean => true;

export function usePageEditMode(_pageId?: string): PageEditModeState {
  const [editMode, setEditMode] = useAtom(currentPageEditModeAtom);
  return {
    editMode,
    changeEditMode: setEditMode,
    isCheckingLock: false,
    isLocked: false,
    verificationUnavailable: false,
    retryingVerification: false,
    retryVerification: noop,
  };
}

export function usePageSyncPermission(_pageId?: string): () => boolean {
  return alwaysAllowSync;
}

export function usePageEditLockSync(_pageId?: string): void {}

export function usePageEditLockCheck(_pageId?: string): void {}
