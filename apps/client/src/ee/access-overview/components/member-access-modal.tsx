// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
export type AccessOverviewMember = {
  id: string;
  name: string;
  email: string;
  avatarUrl?: string;
  role: string;
  deactivatedAt: Date | null;
};

export function MemberAccessModal(_props: {
  opened: boolean;
  onClose: () => void;
  member: AccessOverviewMember;
}): null {
  return null;
}
