// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type { TFunction } from "i18next";
import type { VerificationStatus } from "@/ee/page-verification/types/page-verification.types";

export function getStatusLabel(
  status: VerificationStatus,
  t: TFunction,
): string {
  return t(status);
}

export function getStatusCssColor(_status: VerificationStatus): string {
  return "var(--mantine-color-gray-6)";
}
