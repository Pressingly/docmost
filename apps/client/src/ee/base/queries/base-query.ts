// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import { useMutation, type UseMutationResult } from "@tanstack/react-query";
import type { BaseTemplate } from "@/ee/base/types/base.types";
import { notAvailable } from "@/ee/stub-utils.ts";

export type BaseSummary = {
  permissions?: { canEdit?: boolean };
};

export type BaseQueryState = {
  data: BaseSummary | undefined;
  isLoading: boolean;
  isError: boolean;
};

export type ConvertPageToBaseInput = {
  pageId: string;
  template?: BaseTemplate;
};

export function useBaseQuery(pageId: string): BaseQueryState {
  return { data: undefined, isLoading: false, isError: Boolean(pageId) };
}

export function useConvertPageToBaseMutation(): UseMutationResult<
  void,
  Error,
  ConvertPageToBaseInput
> {
  return useMutation({
    mutationFn: (_input: ConvertPageToBaseInput) => notAvailable<void>(),
  });
}
