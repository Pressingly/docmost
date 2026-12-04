// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type { IAuthProvider } from "@/ee/security/types/security.types.ts";

export async function getSsoProviders(): Promise<IAuthProvider[]> {
  return [];
}
