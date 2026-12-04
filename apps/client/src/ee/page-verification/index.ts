// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
export {
  usePageEditMode,
  usePageEditLockSync,
} from "@/ee/page-verification/hooks/use-page-edit-mode";

export function PageVerificationBadge(_props: { readOnly?: boolean }): null {
  return null;
}

export function PageVerificationMenuItem(_props: {
  pageId?: string;
  onClick: () => void;
}): null {
  return null;
}

export function PageVerificationModal(_props: {
  pageId: string;
  opened: boolean;
  onClose: () => void;
}): null {
  return null;
}
