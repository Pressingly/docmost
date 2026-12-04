// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type { IPagination } from "@/lib/types.ts";
import { emptyPage } from "@/ee/stub-utils.ts";

export async function getVerificationList(_params: {
  limit?: number;
}): Promise<IPagination<unknown>> {
  return emptyPage();
}
