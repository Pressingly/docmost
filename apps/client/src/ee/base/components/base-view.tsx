// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type { ReactNode } from "react";
import type { IPage } from "@/features/page/types/page.types.ts";

export function BaseView(_props: {
  pageId: string;
  embedded?: boolean;
  editable: boolean;
}): null {
  return null;
}

export function BasePageView(_props: {
  page: IPage;
  editable: boolean;
  titleSlot?: ReactNode;
  loadingTitleSlot?: ReactNode;
}): null {
  return null;
}
