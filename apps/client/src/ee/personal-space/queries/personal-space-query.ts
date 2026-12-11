// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
export type PersonalSpace = {
  slug: string;
};

export type PersonalSpaceQueryResult = {
  data: PersonalSpace | undefined;
};

const NO_PERSONAL_SPACE: PersonalSpaceQueryResult = { data: undefined };

export function usePersonalSpaceQuery(
  _enabled: boolean,
): PersonalSpaceQueryResult {
  return NO_PERSONAL_SPACE;
}
