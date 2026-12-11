// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import type { ReactNode } from "react";

export type AnnouncementBannersProps = {
  surface: "app" | "public";
  onHeightChange?: (height: number) => void;
  leading?: ReactNode;
  leadingKey?: string;
};

export default function AnnouncementBanners(
  _props: AnnouncementBannersProps,
): null {
  return null;
}
