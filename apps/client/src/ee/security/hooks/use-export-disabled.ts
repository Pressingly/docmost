// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
export type ExportDisabledState = {
  exportDisabled: boolean;
  exportDisabledLabel: string | null;
};

const EXPORT_ALLOWED: ExportDisabledState = {
  exportDisabled: false,
  exportDisabledLabel: null,
};

export function useExportDisabled(_spaceSlugOrId?: string): ExportDisabledState {
  return EXPORT_ALLOWED;
}
