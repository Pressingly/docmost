// Clean-room stub (FOSS-877): written from AGPL core call sites only, contains no Docmost Enterprise code.
import { noop } from "@/ee/stub-utils.ts";

export type AiSearchSource = {
  pageId: string;
  title: string;
};

export type AiSearchResponse = {
  answer: string;
  sources: AiSearchSource[];
};

export type AiSearchState = {
  data: AiSearchResponse | undefined;
  isPending: boolean;
  mutate: (params: unknown) => void;
  reset: () => void;
  error: Error | null;
  streamingAnswer: string;
  streamingSources: AiSearchSource[];
  clearStreaming: () => void;
};

const IDLE_AI_SEARCH: AiSearchState = {
  data: undefined,
  isPending: false,
  mutate: noop,
  reset: noop,
  error: null,
  streamingAnswer: "",
  streamingSources: [],
  clearStreaming: noop,
};

export function useAiSearch(): AiSearchState {
  return IDLE_AI_SEARCH;
}
