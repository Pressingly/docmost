// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import {
  NO_ENTITLEMENTS,
  type Entitlements,
} from "@/ee/entitlement/entitlement-atom";

export function useEntitlements(): UseQueryResult<Entitlements, Error> {
  return useQuery({
    queryKey: ["entitlements"],
    queryFn: async () => NO_ENTITLEMENTS,
  });
}
