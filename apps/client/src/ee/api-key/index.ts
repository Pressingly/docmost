// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type { IPagination } from "@/lib/types.ts";
import { emptyPage } from "@/ee/stub-utils.ts";

export interface IApiKey {
  id: string;
  name: string;
}

export type ApiKeyListParams = {
  adminView?: boolean;
};

export async function getApiKeys(
  _params: ApiKeyListParams,
): Promise<IPagination<IApiKey>> {
  return emptyPage<IApiKey>();
}
